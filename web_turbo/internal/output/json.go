package output

import (
	"encoding/json"
	"os"
)

type Result struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Length int    `json:"length"`
	Risk   string `json:"risk"`
	Type   string `json:"type"`
}

func WriteJSON(file string, results []Result) error {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}
