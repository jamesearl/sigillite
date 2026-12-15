package sigillite_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/config"
)

const instanceDir = "/etc/sigillite/"

func example(t *testing.T, parts ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{"examples"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// manifestData reads the entries under data or stringData of a manifest that holds one object. a value is either
// plain or a block scalar, whose indentation is removed
func manifestData(t *testing.T, manifest string) map[string]string {
	t.Helper()
	_, body, ok := strings.Cut(manifest, "\ndata:\n")
	if !ok {
		if _, body, ok = strings.Cut(manifest, "\nstringData:\n"); !ok {
			t.Fatal("no data")
		}
	}
	out := map[string]string{}
	name := ""
	for line := range strings.Lines(body) {
		if text, ok := strings.CutPrefix(line, "    "); ok && name != "" {
			out[name] += text
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.HasPrefix(line, "  ") {
			t.Fatalf("unexpected line %q", line)
		}
		name = ""
		if value = strings.TrimSpace(value); value == "|" {
			name, value = key, ""
		}
		out[key] = value
	}
	return out
}

func submatches(re, s string) []string {
	var out []string
	for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	slices.Sort(out)
	return out
}

type exampleInstance struct {
	Profiles  map[string]string `json:"profiles"`
	Upstreams []struct {
		ListenPort int    `json:"listen_port"`
		KeyFile    string `json:"key_file"`
		Grants     []struct {
			DigestFile string `json:"digest_file"`
		} `json:"grants"`
	} `json:"upstreams"`
}

func (e exampleInstance) profilePath() string {
	for _, path := range e.Profiles {
		return path
	}
	return ""
}

func parseExample(t *testing.T, text string) exampleInstance {
	t.Helper()
	var inst exampleInstance
	if err := json.Unmarshal([]byte(text), &inst); err != nil {
		t.Fatal(err)
	}
	if len(inst.Upstreams) != 1 || len(inst.Upstreams[0].Grants) != 1 || len(inst.Profiles) != 1 {
		t.Fatalf("want one profile, upstream and grant: %+v", inst)
	}
	return inst
}

func TestExampleConfigsLoad(t *testing.T) {
	compose := example(t, "compose", "instance", "config.json")
	kubernetes := manifestData(t, example(t, "kubernetes", "configmap.yaml"))["config.json"]
	for name, text := range map[string]string{"compose": compose, "kubernetes": kubernetes} {
		if err := load(t, text); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		broken := strings.Replace(text, `"routes": [`, `"routes": ["no_such_route", `, 1)
		if broken == text || load(t, broken) == nil {
			t.Errorf("%s: loads with a grant naming an unknown route", name)
		}
	}
	if compose != kubernetes {
		t.Errorf("the configs differ:\n%s\n%s", compose, kubernetes)
	}
}

func TestExampleConfigMapProfile(t *testing.T) {
	data := manifestData(t, example(t, "kubernetes", "configmap.yaml"))
	name := filepath.Base(parseExample(t, data["config.json"]).profilePath())
	want, err := os.ReadFile(filepath.Join("profiles", name))
	if err != nil {
		t.Fatal(err)
	}
	if got := data[name]; got != string(want) {
		t.Errorf("%s in the ConfigMap differs from the one in profiles:\n%s", name, got)
	}
}

func TestExampleVolumePaths(t *testing.T) {
	configMap := manifestData(t, example(t, "kubernetes", "configmap.yaml"))
	secret := manifestData(t, example(t, "kubernetes", "secret.yaml"))
	inst := parseExample(t, configMap["config.json"])
	for _, path := range []string{
		inst.profilePath(), inst.Upstreams[0].KeyFile, inst.Upstreams[0].Grants[0].DigestFile,
	} {
		name, ok := strings.CutPrefix(path, instanceDir)
		_, inConfigMap := configMap[name]
		_, inSecret := secret[name]
		if !ok || strings.Contains(name, "/") || inConfigMap == inSecret {
			t.Errorf("%s: want a file directly in %s from exactly one of the ConfigMap and the Secret", path, instanceDir)
		}
	}
	deployment := example(t, "kubernetes", "deployment.yaml")
	if strings.Contains(deployment, "items:") {
		t.Error("the volume lists items, so a key added to the Secret needs a Deployment change")
	}
	for kind, file := range map[string]string{"configMap": "configmap.yaml", "secret": "secret.yaml"} {
		names := submatches(`(?m)^metadata:\n  name: (\S+)$`, example(t, "kubernetes", file))
		if len(names) != 1 {
			t.Fatalf("%s: names %v", file, names)
		}
		re := regexp.MustCompile(`(?m)^ +- ` + kind + `:\n +name: ` + regexp.QuoteMeta(names[0]) + `$`)
		if !re.MatchString(deployment) {
			t.Errorf("the volume does not take the whole %s %s", kind, names[0])
		}
	}
}

func TestExampleMountDirectory(t *testing.T) {
	want := []string{strings.TrimSuffix(instanceDir, "/")}
	if got := submatches(`(?m)^ +target: (/\S+)$`, example(t, "compose", "compose.yaml")); !slices.Equal(got, want) {
		t.Errorf("compose.yaml mounts at %v, want %v", got, want)
	}
	got := submatches(`(?m)^ +mountPath: (\S+)$`, example(t, "kubernetes", "deployment.yaml"))
	if !slices.Equal(got, want) {
		t.Errorf("deployment.yaml mounts at %v, want %v", got, want)
	}
}

func TestExamplePorts(t *testing.T) {
	inst := parseExample(t, example(t, "compose", "instance", "config.json"))
	port := strconv.Itoa(inst.Upstreams[0].ListenPort)
	for _, tc := range []struct{ file, re string }{
		{"compose/compose.yaml", `(?m)^ +- "[0-9]+:([0-9]+)"$`},
		{"kubernetes/deployment.yaml", `(?m)^ +containerPort: ([0-9]+)$`},
		{"kubernetes/deployment.yaml", `(?m)^ +port: ([0-9]+)$`},
		{"kubernetes/service.yaml", `(?m)^ +port: ([0-9]+)$`},
		{"kubernetes/networkpolicy.yaml", `(?m)^ +port: ([0-9]+)$`},
	} {
		got := submatches(tc.re, example(t, filepath.FromSlash(tc.file)))
		if !slices.Equal(got, []string{port}) {
			t.Errorf("%s: %s finds %v, want %s", tc.file, tc.re, got, port)
		}
	}
}

func TestExampleSecretNeedsFillingIn(t *testing.T) {
	text := manifestData(t, example(t, "kubernetes", "configmap.yaml"))["config.json"]
	secret := manifestData(t, example(t, "kubernetes", "secret.yaml"))
	inst := parseExample(t, text)
	good := files(t, text)
	for _, path := range []string{inst.Upstreams[0].KeyFile, inst.Upstreams[0].Grants[0].DigestFile} {
		placeholder, ok := secret[filepath.Base(path)]
		if !ok || placeholder == "" {
			t.Fatalf("no placeholder for %s", path)
		}
		_, err := config.Parse([]byte(text), func(p string) ([]byte, error) {
			if p == path {
				return []byte(placeholder), nil
			}
			return good(p)
		})
		if err == nil || strings.Contains(err.Error(), placeholder) {
			t.Errorf("%s left as %q: %v", path, placeholder, err)
		}
	}
}

func TestImageReferencesAgree(t *testing.T) {
	pages := docPages(t)
	err := filepath.WalkDir("examples", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			pages = append(pages, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string][]string{}
	for _, page := range pages {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, tag := range submatches(`ghcr\.io/jamesearl/sigillite:([\w.-]+)`, string(data)) {
			found[tag] = append(found[tag], page)
		}
	}
	if len(found) != 1 {
		t.Errorf("want one image tag everywhere: %v", found)
	}
	for tag := range found {
		if !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(tag) {
			t.Errorf("tag %q", tag)
		}
	}
}

func TestManifestData(t *testing.T) {
	got := manifestData(t, "kind: ConfigMap\ndata:\n  # text\n  a.json: |\n    {\n      \"b\": 1\n    }\n  c: d e\n")
	if want := map[string]string{"a.json": "{\n  \"b\": 1\n}\n", "c": "d e"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
