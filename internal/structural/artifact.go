package structural

// Form is how an artifact carries its YAML.
type Form int

const (
	// FormYAML is a standalone YAML file (aip.yaml, specification-reference and required-check documents).
	FormYAML Form = iota
	// FormMarkdown is a story: YAML front matter between "---" lines, then a Markdown body.
	FormMarkdown
)

// LoadArtifact applies stages 1 to 5 and returns the instance and, for FormMarkdown, the body.
func LoadArtifact(data []byte, form Form) (map[string]any, string, error) {
	text, err := Decode(data)
	if err != nil {
		return nil, "", err
	}
	if form == FormMarkdown {
		yamlText, body, err := SplitFrontMatter(text)
		if err != nil {
			return nil, "", err
		}
		instance, err := ParseYAML(yamlText, false)
		return instance, body, err
	}
	instance, err := ParseYAML(text, true)
	return instance, "", err
}
