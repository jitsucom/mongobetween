package mongo

// Pre-allocated tag prefixes
const (
	tagPrefixAddress = "address:"
	tagPrefixSuccess = "success:"
)

// Pre-allocated common tag values
var (
	tagSuccessTrue  = tagPrefixSuccess + "true"
	tagSuccessFalse = tagPrefixSuccess + "false"
)

func successTag(success bool) string {
	if success {
		return tagSuccessTrue
	}
	return tagSuccessFalse
}

func addressTag(addr string) string {
	return tagPrefixAddress + addr
}
