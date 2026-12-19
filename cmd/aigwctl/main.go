// Command aigwctl is the CLI for managing aigw-control-plane GitOps manifests,
// secrets, virtual keys, nodes, and configuration revisions.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	server := os.Getenv("AIGW_CP_URL")
	if server == "" {
		server = "http://127.0.0.1:18080"
	}
	token := os.Getenv("AIGW_CP_TOKEN")

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "diff":
		runGitOps(server, token, "plan", args)
	case "apply":
		runGitOps(server, token, "apply", args)
	case "export":
		runExport(server, token, args)
	case "secret":
		runSecret(server, token, args)
	case "vk":
		runVK(server, token, args)
	case "nodes":
		runNodes(server, token)
	case "revisions":
		runRevisions(server, token, args)
	default:
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `aigwctl - AI Gateway Control Plane CLI

Environment:
  AIGW_CP_URL    Control plane HTTP URL (default http://127.0.0.1:18080)
  AIGW_CP_TOKEN  Bearer JWT or API Token

Commands:
  diff -f <file|dir> [--source-ref=cli]
  apply -f <file|dir> [--prune] [--source-ref=cli]
  export [--output=out.yaml]
  secret list | set <name> --kind=GENERIC --purpose=PROVIDER_CREDENTIAL --from-file=<path>
  vk list --team=<id> | create --team=<id> --member=<id> --verifier=<secret> [--models=*] [--routes=*]
  nodes status
  revisions list | rollback <rev>
`)
}

func runGitOps(server, token, op string, args []string) {
	fs := flag.NewFlagSet(op, flag.ExitOnError)
	path := fs.String("f", "", "YAML file or directory")
	prune := fs.Bool("prune", false, "prune orphaned gitops resources")
	sourceRef := fs.String("source-ref", "cli", "gitops source reference")
	_ = fs.Parse(args)
	if *path == "" {
		fatalf("-f <file|dir> is required")
	}
	raw, err := readYAMLPath(*path)
	if err != nil {
		fatalf("read yaml: %v", err)
	}
	payload := map[string]any{
		"yaml":       string(raw),
		"prune":      *prune,
		"source_ref": *sourceRef,
	}
	out := doJSON(server, token, http.MethodPost, "/api/v1/gitops/"+op, payload)
	fmt.Println(string(out))
}

func runExport(server, token string, args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	output := fs.String("output", "", "output file path")
	_ = fs.Parse(args)
	out := doRaw(server, token, http.MethodGet, "/api/v1/gitops/export", nil)
	if *output == "" {
		fmt.Print(string(out))
		return
	}
	if err := os.WriteFile(*output, out, 0o600); err != nil {
		fatalf("write %s: %v", *output, err)
	}
}

func runSecret(server, token string, args []string) {
	if len(args) == 0 {
		fatalf("secret subcommand required: list | set")
	}
	switch args[0] {
	case "list":
		fmt.Println(string(doRaw(server, token, http.MethodGet, "/api/v1/secrets", nil)))
	case "set":
		if len(args) < 2 {
			fatalf("secret name required")
		}
		name := args[1]
		fs := flag.NewFlagSet("secret set", flag.ExitOnError)
		kind := fs.String("kind", "GENERIC", "GENERIC|TLS_CERTIFICATE|VALIDATION_CONTEXT")
		purpose := fs.String("purpose", "PROVIDER_CREDENTIAL", "secret purpose")
		fromFile := fs.String("from-file", "", "file containing GENERIC secret value")
		certFile := fs.String("cert", "", "TLS cert PEM file")
		keyFile := fs.String("key", "", "TLS key PEM file")
		caFile := fs.String("ca", "", "CA PEM file")
		_ = fs.Parse(args[2:])

		body := map[string]any{"name": name, "kind": *kind, "purpose": *purpose}
		switch *kind {
		case "GENERIC":
			if strings.TrimSpace(*fromFile) == "" {
				fatalf("--from-file is required for GENERIC secret")
			}
			b, err := os.ReadFile(*fromFile)
			if err != nil {
				fatalf("read %s: %v", *fromFile, err)
			}
			body["value"] = strings.TrimSpace(string(b))
		case "TLS_CERTIFICATE":
			if strings.TrimSpace(*certFile) == "" || strings.TrimSpace(*keyFile) == "" {
				fatalf("--cert and --key are required for TLS_CERTIFICATE secret")
			}
			c, err := os.ReadFile(*certFile)
			if err != nil {
				fatalf("read cert: %v", err)
			}
			k, err := os.ReadFile(*keyFile)
			if err != nil {
				fatalf("read key: %v", err)
			}
			body["cert_pem"] = string(c)
			body["key_pem"] = string(k)
		case "VALIDATION_CONTEXT":
			if strings.TrimSpace(*caFile) == "" {
				fatalf("--ca is required for VALIDATION_CONTEXT secret")
			}
			ca, err := os.ReadFile(*caFile)
			if err != nil {
				fatalf("read ca: %v", err)
			}
			body["ca_pem"] = string(ca)
		default:
			fatalf("unsupported secret --kind %q (expected GENERIC | TLS_CERTIFICATE | VALIDATION_CONTEXT)", *kind)
		}
		fmt.Println(string(doJSON(server, token, http.MethodPost, "/api/v1/secrets", body)))
	default:
		fatalf("unknown secret subcommand %q", args[0])
	}
}

func runVK(server, token string, args []string) {
	if len(args) == 0 {
		fatalf("vk subcommand required: list | create")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("vk list", flag.ExitOnError)
		team := fs.String("team", "", "team_id")
		_ = fs.Parse(args[1:])
		if strings.TrimSpace(*team) == "" {
			fatalf("--team is required for vk list")
		}
		fmt.Println(string(doRaw(server, token, http.MethodGet, "/api/v1/teams/"+*team+"/virtual-keys", nil)))
	case "create":
		fs := flag.NewFlagSet("vk create", flag.ExitOnError)
		team := fs.String("team", "", "team_id")
		member := fs.String("member", "", "member_id")
		verifier := fs.String("verifier", "sds/vk-hmac-v1", "HMAC secret name")
		models := fs.String("models", "*", "comma-separated allowed models")
		routes := fs.String("routes", "*", "comma-separated allowed routes")
		_ = fs.Parse(args[1:])
		if strings.TrimSpace(*team) == "" || strings.TrimSpace(*member) == "" {
			fatalf("--team and --member are required for vk create")
		}
		body := map[string]any{
			"member_id":            *member,
			"verifier_secret_name": *verifier,
			"allowed_models":       strings.Split(*models, ","),
			"allowed_routes":       strings.Split(*routes, ","),
		}
		fmt.Println(string(doJSON(server, token, http.MethodPost, "/api/v1/teams/"+*team+"/virtual-keys", body)))
	default:
		fatalf("unknown vk subcommand %q", args[0])
	}
}

func runNodes(server, token string) {
	fmt.Println(string(doRaw(server, token, http.MethodGet, "/api/v1/nodes", nil)))
}

func runRevisions(server, token string, args []string) {
	if len(args) == 0 || args[0] == "list" {
		fmt.Println(string(doRaw(server, token, http.MethodGet, "/api/v1/revisions", nil)))
		return
	}
	if args[0] == "rollback" && len(args) >= 2 {
		fmt.Println(string(doJSON(server, token, http.MethodPost, "/api/v1/revisions/"+args[1]+"/rollback", map[string]any{})))
		return
	}
	fatalf("unknown revisions subcommand")
}

func readYAMLPath(p string) ([]byte, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return os.ReadFile(p)
	}
	var buf bytes.Buffer
	err = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml") {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			buf.Write(b)
			buf.WriteString("\n---\n")
		}
		return nil
	})
	return buf.Bytes(), err
}

func doJSON(server, token, method, path string, body any) []byte {
	b, _ := json.Marshal(body)
	return doRaw(server, token, method, path, b)
}

func doRaw(server, token, method, path string, body []byte) []byte {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, strings.TrimRight(server, "/")+path, r)
	if err != nil {
		fatalf("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	cli := &http.Client{Timeout: 15 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		fatalf("http: %v", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		fatalf("HTTP %d: %s", resp.StatusCode, string(out))
	}
	return out
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
