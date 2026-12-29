package core

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// PatchClashYAML applies small structured edits to the user's
// Clash YAML in place via yaml.Node, preserving anchors,
// comments, flow style and fields mao does not understand
// (snell, vless encryption, rule-providers, ...). Regenerating
// YAML from the internal profile dropped all of those on any
// UI edit (真机 2026-12-29: 导入不丢行).
//
// Patch JSON, all fields optional:
//
//	{"mode":"global"}
//	{"ipv6":true} {"mixed-port":7890} {"sniffer":true}
//	{"dns":{...clash dns fields merged...}}
//	{"addProxy":{...proxy mapping, replace same name...}}
//	{"removeProxy":"name"}
//	{"groupMembers":{"member":"x","groups":["PROXY","YouTube"]}}
//	{"joinMainGroups":"x"}
//	{"prependRules":["DOMAIN-SUFFIX,x.com,DIRECT"]}
func PatchClashYAML(yamlText, patchJSON string) (string, error) {
	var patch map[string]any
	if err := json.Unmarshal([]byte(patchJSON), &patch); err != nil {
		return "", fmt.Errorf("patch: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		return "", fmt.Errorf("yaml: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("yaml: empty config")
	}
	root := doc.Content[0]
	if mode, ok := patch["mode"].(string); ok && mode != "" {
		setMapValue(root, "mode", scalarNode(mode))
	}
	// Top-level scalars the network-settings page edits. Without
	// these, mutateProfile only changed the internal JSON and
	// the authoritative YAML (Mihomo path) never saw the toggle
	// (入口审计 2026-12-29: 开关点了没生效).
	if v, ok := patch["ipv6"].(bool); ok {
		setMapValue(root, "ipv6", anyNode(v))
	}
	if v, ok := patch["mixed-port"].(float64); ok {
		setMapValue(root, "mixed-port", anyNode(int(v)))
	}
	if v, ok := patch["sniffer"].(bool); ok {
		node := mapValue(root, "sniffer")
		if node == nil || node.Kind != yaml.MappingNode {
			node = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setMapValue(root, "sniffer", node)
		}
		setMapValue(node, "enable", anyNode(v))
	}
	if rules, ok := patch["prependRules"].([]any); ok && len(rules) > 0 {
		seq := mapValue(root, "rules")
		if seq == nil || seq.Kind != yaml.SequenceNode {
			seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			setMapValue(root, "rules", seq)
		}
		var head []*yaml.Node
		for _, r := range rules {
			if str, ok := r.(string); ok && str != "" {
				head = append(head, scalarNode(str))
			}
		}
		seq.Content = append(head, seq.Content...)
	}
	if rules, ok := patch["rules"].([]any); ok {
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, r := range rules {
			if str, ok := r.(string); ok && str != "" {
				seq.Content = append(seq.Content, scalarNode(str))
			}
		}
		setMapValue(root, "rules", seq)
	}
	if hosts, ok := patch["hosts"].(map[string]any); ok {
		if len(hosts) == 0 {
			removeMapKey(root, "hosts")
		} else {
			setMapValue(root, "hosts", anyNode(hosts))
		}
	}
	if providers, ok := patch["proxyProviders"].(map[string]any); ok {
		node := mapValue(root, "proxy-providers")
		if node == nil || node.Kind != yaml.MappingNode {
			node = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setMapValue(root, "proxy-providers", node)
		}
		for name, cfg := range providers {
			setMapValue(node, name, anyNode(cfg))
		}
	}
	if dns, ok := patch["dns"].(map[string]any); ok {
		node := mapValue(root, "dns")
		if node == nil || node.Kind != yaml.MappingNode {
			node = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setMapValue(root, "dns", node)
		}
		for key, value := range dns {
			if value == nil {
				removeMapKey(node, key)
			} else {
				setMapValue(node, key, anyNode(value))
			}
		}
	}
	if proxy, ok := patch["addProxy"].(map[string]any); ok {
		name, _ := proxy["name"].(string)
		if name == "" {
			return "", fmt.Errorf("addProxy: name required")
		}
		seq := mapValue(root, "proxies")
		if seq == nil || seq.Kind != yaml.SequenceNode {
			seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			setMapValue(root, "proxies", seq)
		}
		replaced := false
		for i, item := range seq.Content {
			if item.Kind == yaml.MappingNode &&
				scalarOf(mapValue(item, "name")) == name {
				seq.Content[i] = anyNode(proxy)
				replaced = true
			}
		}
		if !replaced {
			seq.Content = append(seq.Content, anyNode(proxy))
		}
		joinMainGroupsNode(root, name)
	}
	if name, ok := patch["removeProxy"].(string); ok && name != "" {
		if seq := mapValue(root, "proxies"); seq != nil {
			kept := seq.Content[:0]
			for _, item := range seq.Content {
				if item.Kind == yaml.MappingNode &&
					scalarOf(mapValue(item, "name")) == name {
					continue
				}
				kept = append(kept, item)
			}
			seq.Content = kept
		}
		forEachGroup(root, func(group *yaml.Node) {
			removeGroupMember(group, name)
		})
	}
	if gm, ok := patch["groupMembers"].(map[string]any); ok {
		member, _ := gm["member"].(string)
		want := map[string]bool{}
		for _, g := range listOf(gm["groups"]) {
			if s, ok := g.(string); ok {
				want[s] = true
			}
		}
		if member != "" {
			forEachGroup(root, func(group *yaml.Node) {
				// Only selector groups are edited here; auto
				// groups (url-test/fallback/region) keep
				// their members (审计 2026-12-29 误删).
				if scalarOf(mapValue(group, "type")) != "select" {
					return
				}
				tag := scalarOf(mapValue(group, "name"))
				if want[tag] {
					addGroupMember(group, member)
				} else {
					removeGroupMember(group, member)
				}
			})
		}
	}
	if gt, ok := patch["groupType"].(map[string]any); ok {
		tag, _ := gt["group"].(string)
		typ, _ := gt["type"].(string)
		if tag != "" && typ != "" {
			forEachGroup(root, func(group *yaml.Node) {
				if scalarOf(mapValue(group, "name")) != tag {
					return
				}
				setMapValue(group, "type", scalarNode(typ))
				if typ == "url-test" || typ == "fallback" ||
					typ == "load-balance" || typ == "smart" {
					if mapValue(group, "url") == nil {
						setMapValue(group, "url",
							scalarNode("https://www.gstatic.com/generate_204"))
					}
					if mapValue(group, "interval") == nil {
						setMapValue(group, "interval",
							&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "300"})
					}
				}
			})
		}
	}
	if member, ok := patch["joinMainGroups"].(string); ok && member != "" {
		joinMainGroupsNode(root, member)
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func scalarNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func anyNode(value any) *yaml.Node {
	node := &yaml.Node{}
	if err := node.Encode(value); err != nil {
		return scalarNode(fmt.Sprint(value))
	}
	return node
}

func mapValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func setMapValue(mapping *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, scalarNode(key), value)
}

func removeMapKey(mapping *yaml.Node, key string) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content = append(
				mapping.Content[:i], mapping.Content[i+2:]...)
			return
		}
	}
}

func scalarOf(node *yaml.Node) string {
	if node == nil {
		return ""
	}
	return node.Value
}

func forEachGroup(root *yaml.Node, fn func(*yaml.Node)) {
	seq := mapValue(root, "proxy-groups")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return
	}
	for _, item := range seq.Content {
		if item.Kind == yaml.MappingNode {
			fn(item)
		}
	}
}

// groupProxies returns the group's proxies sequence, expanding
// an anchor alias into an explicit copy first: editing a shared
// anchor in place would change every group using it.
func groupProxies(group *yaml.Node, create bool) *yaml.Node {
	node := mapValue(group, "proxies")
	if node != nil && node.Kind == yaml.AliasNode && node.Alias != nil {
		copied := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range node.Alias.Content {
			dup := *item
			copied.Content = append(copied.Content, &dup)
		}
		setMapValue(group, "proxies", copied)
		return copied
	}
	if node == nil && create {
		node = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		setMapValue(group, "proxies", node)
	}
	if node != nil && node.Kind != yaml.SequenceNode {
		return nil
	}
	return node
}

func addGroupMember(group *yaml.Node, member string) {
	seq := groupProxies(group, true)
	if seq == nil {
		return
	}
	for _, item := range seq.Content {
		if item.Value == member {
			return
		}
	}
	seq.Content = append(seq.Content, scalarNode(member))
}

func removeGroupMember(group *yaml.Node, member string) {
	seq := groupProxies(group, false)
	if seq == nil {
		return
	}
	kept := seq.Content[:0]
	for _, item := range seq.Content {
		if item.Value != member {
			kept = append(kept, item)
		}
	}
	seq.Content = kept
}

// joinMainGroupsNode adds a node to PROXY/Global/include-all
// groups so a visually added node (tsubasa included) is
// selectable without hand-editing YAML.
func joinMainGroupsNode(root *yaml.Node, member string) {
	joined := false
	forEachGroup(root, func(group *yaml.Node) {
		tag := scalarOf(mapValue(group, "name"))
		includeAll := scalarOf(mapValue(group, "include-all")) == "true"
		if strings.EqualFold(tag, "proxy") || tag == "Global" || includeAll {
			addGroupMember(group, member)
			joined = true
		}
	})
	if !joined {
		seq := mapValue(root, "proxy-groups")
		if seq == nil || seq.Kind != yaml.SequenceNode {
			seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			setMapValue(root, "proxy-groups", seq)
		}
		group := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMapValue(group, "name", scalarNode("Proxy"))
		setMapValue(group, "type", scalarNode("select"))
		members := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		members.Content = append(members.Content,
			scalarNode(member), scalarNode("DIRECT"))
		setMapValue(group, "proxies", members)
		seq.Content = append([]*yaml.Node{group}, seq.Content...)
	}
}
