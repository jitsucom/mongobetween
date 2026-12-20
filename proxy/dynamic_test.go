package proxy

import (
	"go.uber.org/zap"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDynamic(t *testing.T) {
	json := `{
	  "Clusters": {
		":12345": {
		  "DisableWrites": true,
		  "RedirectTo": ""
		},
		"/var/tmp/mongo.sock": {
		  "DisableWrites": false,
		  "RedirectTo": "/var/tmp/another.sock"
		}
	  }
	}`
	f, err := os.CreateTemp("", "*.json")
	assert.Nil(t, err)
	defer func() {
		_ = os.Remove(f.Name())
	}()
	_, err = f.Write([]byte(json))
	assert.Nil(t, err)
	err = f.Close()
	assert.Nil(t, err)

	d, err := NewDynamic(f.Name(), zap.L())
	assert.Nil(t, err)

	dy := d.ForAddress(":12345")
	assert.True(t, dy.DisableWrites)
	assert.Equal(t, dy.RedirectTo, "")

	dy = d.ForAddress("/var/tmp/mongo.sock")
	assert.False(t, dy.DisableWrites)
	assert.Equal(t, dy.RedirectTo, "/var/tmp/another.sock")

	dy = d.ForAddress("non-existent")
	assert.False(t, dy.DisableWrites)
	assert.Equal(t, dy.RedirectTo, "")
}

func TestInvalidReloadKeepsLastConfig(t *testing.T) {
	path := t.TempDir() + "/config.json"
	d := &Dynamic{}
	load := func(body string) error {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return d.poll(path, zap.NewNop())
	}
	assert.NoError(t, load(`{"Clusters":{":1":{"DisableWrites":true,"RedirectTo":":2"}}}`))
	for _, invalid := range []string{`{}`, `{"Clusters":{}}`, `{"Clusters":{":1":null}}`, `{"Clusters":{":1":{"DisableWrite":true}}}`, `{"Clusters":{":1":{}}} {}`} {
		assert.Error(t, load(invalid))
		assert.Equal(t, DynamicCluster{DisableWrites: true, RedirectTo: ":2"}, d.ForAddress(":1"))
	}
	assert.NoError(t, load(`{"Clusters":{":1":{"DisableWrites":false}}}`))
	assert.Equal(t, DynamicCluster{}, d.ForAddress(":1"))
}
