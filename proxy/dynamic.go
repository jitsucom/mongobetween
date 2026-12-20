package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/hashicorp/go-getter"
	"go.uber.org/zap"
)

type Dynamic struct {
	config *DynamicClusters
	mutex  sync.RWMutex
}

type DynamicClusters struct {
	Clusters map[string]DynamicCluster
}

type DynamicCluster struct {
	DisableWrites bool
	RedirectTo    string
}

func NewDynamic(url string, log *zap.Logger) (*Dynamic, error) {
	d := Dynamic{}
	err := d.start(url, log)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (d *Dynamic) ForAddress(address string) DynamicCluster {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	if d.config != nil && d.config.Clusters != nil {
		if v, ok := d.config.Clusters[address]; ok {
			return v
		}
	}

	return DynamicCluster{}
}

func (d *Dynamic) start(url string, log *zap.Logger) error {
	if url == "" {
		return nil
	}

	// poll at least once in the main thread
	if err := d.poll(url, log); err != nil {
		return err
	}

	go func() {
		for {
			time.Sleep(10 * time.Second) // TODO make configurable
			if err := d.poll(url, log); err != nil {
				log.Error("Error polling dynamic configuration", zap.Error(err))
			}
		}
	}()

	return nil
}

func (d *Dynamic) poll(url string, log *zap.Logger) error {
	f, err := os.CreateTemp("", "*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	err = f.Close() // Close now, reopen after writing
	if err != nil {
		return err
	}

	// Copy the input URI to the temporary file before reading. go-getter supports reading from a variety
	// of input URIs, see https://github.com/hashicorp/go-getter.
	pwd, _ := os.Getwd()
	client := &getter.Client{
		Ctx:  context.Background(),
		Src:  url,
		Dst:  f.Name(),
		Pwd:  pwd,
		Mode: getter.ClientModeFile,
	}
	if err := client.Get(); err != nil {
		// Provider errors can include the original URL and credentials.
		return errors.New("failed to fetch dynamic configuration")
	}

	body, err := os.ReadFile(f.Name())
	if err != nil {
		return err
	}

	// Validate the entire snapshot before replacing the last good policy.
	var snapshot struct {
		Clusters map[string]*DynamicCluster
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if !json.Valid(body) || decoder.Decode(&snapshot) != nil || len(snapshot.Clusters) == 0 {
		return errors.New("invalid dynamic configuration: expected a nonempty Clusters map with known fields")
	}

	config := DynamicClusters{Clusters: make(map[string]DynamicCluster, len(snapshot.Clusters))}
	for address, cluster := range snapshot.Clusters {
		if address == "" || cluster == nil {
			return errors.New("invalid dynamic cluster entry")
		}
		config.Clusters[address] = *cluster
	}

	d.mutex.Lock()
	defer d.mutex.Unlock()

	newConfig, _ := json.Marshal(config)
	if d.config == nil {
		log.Info("Loaded dynamic config", zap.String("config", string(newConfig)))
	} else {
		oldConfig, _ := json.Marshal(*d.config)
		if !bytes.Equal(oldConfig, newConfig) {
			log.Info("Updated dynamic config", zap.String("config", string(newConfig)), zap.String("old_config", string(oldConfig)))
		}
	}

	d.config = &config
	return nil
}
