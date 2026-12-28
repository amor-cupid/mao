package core

import (
"encoding/json"
"strings"
"testing"
)

func TestPrepareMihomoKeepsTsubasaType(t *testing.T) {
yamlText := `
mixed-port: 7890
secret: hunter2
proxies:
  - {name: tsu-1, type: tsubasa, server: 192.0.2.1, port: 15300, password: abc, obfs: tls}
  - {name: vl-1, type: vless, server: 192.0.2.2, port: 443, uuid: 00000000-0000-0000-0000-000000000001}
proxy-groups:
  - {name: PROXY, type: select, proxies: [tsu-1, vl-1]}
  - {name: Smart, type: smart, uselightgbm: true, collectdata: true, proxies: [tsu-1, vl-1]}
rules:
  - MATCH,PROXY
`
out, err := PrepareMihomo(yamlText, 42)
if err != nil {
t.Fatal(err)
}
var made map[string]string
if err := json.Unmarshal([]byte(out), &made); err != nil {
t.Fatal(err)
}
y := made["yaml"]
for _, want := range []string{"type: tsubasa", "file-descriptor: 42",
"external-controller: 127.0.0.1:9090", "stack: gvisor",
"store-selected: false"} {
if !strings.Contains(y, want) {
t.Errorf("prepared yaml missing %q\n%s", want, y)
}
}
if strings.Contains(y, "hunter2") {
t.Error("secret must be stripped for the local clash API")
}
var links map[string]string
if err := json.Unmarshal([]byte(made["tsubasa"]), &links); err != nil {
t.Fatal(err)
}
if !strings.Contains(links["tsu-1"], "socks-listen") {
t.Errorf("tsubasa toml not collected: %v", links)
}
}
