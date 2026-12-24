module github.com/barisakdas/aip

go 1.27.5

require (
	github.com/dlclark/regexp2 v1.12.0
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	go.yaml.in/yaml/v3 v3.0.5
)

require golang.org/x/text v0.41.0 // indirect

// AIP-patched copy of v3.0.5; see third_party/go-yaml-v3/AIP-PATCH.md.
replace go.yaml.in/yaml/v3 => ./third_party/go-yaml-v3
