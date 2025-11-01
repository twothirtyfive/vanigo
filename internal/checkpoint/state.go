package checkpoint

import (
	"encoding/json"
	"os"
	"time"
)

type State struct {
	Path      string    `json:"-"`
	ChainID   string    `json:"chain_id"`
	Workers   uint32    `json:"workers"`
	Chunk     int       `json:"chunk"`
	Batch     int       `json:"batch"`
	Tested    uint64    `json:"tested"`
	Rate      float64   `json:"rate"`
	LastSaved time.Time `json:"-"`
}

func Save(path string, st *State) error {
	st.LastSaved = time.Now()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(st)
}

func Load(path string) (*State, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var s State
	if err := json.NewDecoder(f).Decode(&s); err != nil {
		return nil, err
	}
	s.Path = path
	s.LastSaved = time.Now()
	return &s, nil
}
