package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	composeDotenv "github.com/compose-spec/compose-go/v2/dotenv"
	"github.com/docker/cli/pkg/kvfile"
	"github.com/joho/godotenv"
)

type OutRow struct {
	DockerCli     map[string]string `json:"docker_cli"`
	DockerCompose map[string]string `json:"docker_compose"`
	GoGodotenv    map[string]string `json:"go_godotenv"`
}

func main() {
	var samples []string
	if err := json.NewDecoder(os.Stdin).Decode(&samples); err != nil {
		fmt.Fprintf(os.Stderr, "decode error: %v\n", err)
		os.Exit(1)
	}
	emptyLookup := func(k string) (string, bool) { return "", false }

	out := make([]OutRow, len(samples))
	for i, s := range samples {
		// 1. Docker CLI kvfile.Parse
		dcMap := map[string]string{}
		if lines, err := kvfile.Parse(strings.NewReader(s), emptyLookup); err == nil {
			for _, kv := range lines {
				if k, v, ok := strings.Cut(kv, "="); ok {
					dcMap[k] = v
				}
			}
		}

		// 2. Docker Compose compose-go/v2/dotenv
		compMap, err := composeDotenv.UnmarshalWithLookup(s, emptyLookup)
		if err != nil || compMap == nil {
			compMap = map[string]string{}
		}

		// 3. Go joho/godotenv
		goMap, err := godotenv.Unmarshal(s)
		if err != nil || goMap == nil {
			goMap = map[string]string{}
		}

		out[i] = OutRow{
			DockerCli:     dcMap,
			DockerCompose: compMap,
			GoGodotenv:    goMap,
		}
	}

	b, _ := json.Marshal(out)
	fmt.Print(string(b))
}
