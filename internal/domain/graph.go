package domain

import (
	"fmt"
	"sort"
	"strings"
)

type GraphFormat string

const (
	GraphFormatGraphviz   GraphFormat = "graphviz"
	GraphFormatMermaid    GraphFormat = "mermaid"
	GraphFormatMermaidELK GraphFormat = "mermaid-elk"
)

func ParseGraphFormat(raw string) (GraphFormat, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(GraphFormatGraphviz):
		return GraphFormatGraphviz, nil
	case string(GraphFormatMermaid):
		return GraphFormatMermaid, nil
	case string(GraphFormatMermaidELK):
		return GraphFormatMermaidELK, nil
	default:
		return "", fmt.Errorf("unsupported graph format %q (expected graphviz, mermaid, or mermaid-elk)", raw)
	}
}

func (f GraphFormat) FileExtension() string {
	switch f {
	case GraphFormatMermaid, GraphFormatMermaidELK:
		return ".mmd"
	default:
		return ".dot"
	}
}

func (f GraphFormat) ContentType() string {
	switch f {
	case GraphFormatMermaid, GraphFormatMermaidELK:
		return "text/plain; charset=utf-8"
	default:
		return "text/vnd.graphviz; charset=utf-8"
	}
}

type GraphObjectType string

const (
	GraphObjectGroup          GraphObjectType = "group"
	GraphObjectBuiltinGroup   GraphObjectType = "builtin-group"
	GraphObjectServiceAccount GraphObjectType = "service-account"
	GraphObjectPerson         GraphObjectType = "person"
)

var AllGraphObjectTypes = []GraphObjectType{
	GraphObjectGroup,
	GraphObjectBuiltinGroup,
	GraphObjectServiceAccount,
	GraphObjectPerson,
}

func ParseGraphFilters(values []string) ([]GraphObjectType, error) {
	if len(values) == 0 {
		return append([]GraphObjectType(nil), AllGraphObjectTypes...), nil
	}
	selected := make(map[GraphObjectType]bool, len(AllGraphObjectTypes))
	for _, raw := range values {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		switch GraphObjectType(v) {
		case GraphObjectGroup, GraphObjectBuiltinGroup, GraphObjectServiceAccount, GraphObjectPerson:
			selected[GraphObjectType(v)] = true
		default:
			return nil, fmt.Errorf("unsupported graph filter %q", raw)
		}
	}
	if len(selected) == 0 {
		return append([]GraphObjectType(nil), AllGraphObjectTypes...), nil
	}
	out := make([]GraphObjectType, 0, len(selected))
	for _, typ := range AllGraphObjectTypes {
		if selected[typ] {
			out = append(out, typ)
		}
	}
	return out, nil
}

type GraphNode struct {
	ID    string
	Label string
	Type  GraphObjectType
	UUID  string
}

type GraphEdge struct {
	From string
	To   string
}

type MembershipGraph struct {
	Nodes []GraphNode
	Edges []GraphEdge
}

// IsBuiltinGroup classifies a Kanidm group as a built-in group vs a custom group.
// Kanidm assigns built-in entries UUIDs in the reserved 00000000-0000-0000-0000-xxxxxxxxxxxx range.
func IsBuiltinGroup(g Group) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(g.ID)), "00000000-0000-0000-0000-") {
		return true
	}
	for _, cls := range g.Attrs["class"] {
		switch strings.ToLower(strings.TrimSpace(cls)) {
		case "builtin", "system":
			return true
		}
	}
	return false
}

func graphTypeOrder(t GraphObjectType) int {
	switch t {
	case GraphObjectGroup:
		return 0
	case GraphObjectBuiltinGroup:
		return 1
	case GraphObjectServiceAccount:
		return 2
	case GraphObjectPerson:
		return 3
	default:
		return 4
	}
}

func canonicalNodeID(spn, name, uuid string) string {
	if v := strings.TrimSpace(spn); v != "" {
		return v
	}
	if v := strings.TrimSpace(name); v != "" {
		return v
	}
	return strings.TrimSpace(uuid)
}

func BuildMembershipGraph(groups []Group, people []Person, serviceAccounts []ServiceAccount, filters []GraphObjectType) MembershipGraph {
	allowed := make(map[GraphObjectType]bool, len(AllGraphObjectTypes))
	if len(filters) == 0 {
		for _, typ := range AllGraphObjectTypes {
			allowed[typ] = true
		}
	} else {
		for _, typ := range filters {
			allowed[typ] = true
		}
	}

	nodesByID := make(map[string]GraphNode)
	lookup := make(map[string]string)

	register := func(node GraphNode, aliases ...string) {
		if node.ID == "" {
			return
		}
		if _, exists := nodesByID[node.ID]; !exists {
			nodesByID[node.ID] = node
		}
		lookup[strings.ToLower(node.ID)] = node.ID
		for _, alias := range aliases {
			if k := strings.ToLower(strings.TrimSpace(alias)); k != "" {
				if _, exists := lookup[k]; !exists {
					lookup[k] = node.ID
				}
			}
		}
	}

	for _, g := range groups {
		typ := GraphObjectGroup
		if IsBuiltinGroup(g) {
			typ = GraphObjectBuiltinGroup
		}
		if !allowed[typ] {
			continue
		}
		id := canonicalNodeID(first(g.Attrs, "spn"), g.Name, g.ID)
		register(GraphNode{ID: id, Label: id, Type: typ, UUID: g.ID}, g.Name, g.ID, first(g.Attrs, "spn"))
	}

	if allowed[GraphObjectServiceAccount] {
		for _, sa := range serviceAccounts {
			id := canonicalNodeID(sa.SPN, sa.Name, sa.ID)
			register(GraphNode{ID: id, Label: id, Type: GraphObjectServiceAccount, UUID: sa.ID}, sa.Name, sa.ID, sa.SPN)
		}
	}

	if allowed[GraphObjectPerson] {
		for _, p := range people {
			id := canonicalNodeID(p.SPN, p.Name, p.ID)
			register(GraphNode{ID: id, Label: id, Type: GraphObjectPerson, UUID: p.ID}, p.Name, p.ID, p.SPN)
		}
	}

	nodes := make([]GraphNode, 0, len(nodesByID))
	for _, n := range nodesByID {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		oi, oj := graphTypeOrder(nodes[i].Type), graphTypeOrder(nodes[j].Type)
		if oi != oj {
			return oi < oj
		}
		return strings.ToLower(nodes[i].ID) < strings.ToLower(nodes[j].ID)
	})

	edgeSeen := make(map[GraphEdge]bool)
	edges := make([]GraphEdge, 0)
	addMemberEdges := func(fromID string, members []string) {
		for _, rawMember := range members {
			memberKey := strings.ToLower(strings.TrimSpace(rawMember))
			if memberKey == "" {
				continue
			}
			toID, ok := lookup[memberKey]
			if !ok || toID == fromID {
				continue
			}
			edge := GraphEdge{From: fromID, To: toID}
			if !edgeSeen[edge] {
				edgeSeen[edge] = true
				edges = append(edges, edge)
			}
		}
	}
	for _, g := range groups {
		fromID := canonicalNodeID(first(g.Attrs, "spn"), g.Name, g.ID)
		if _, ok := nodesByID[fromID]; !ok {
			continue
		}
		addMemberEdges(fromID, g.Members)
		addMemberEdges(fromID, g.Attrs["member"])
		addMemberEdges(fromID, g.Attrs["dynmember"])
	}

	sort.Slice(edges, func(i, j int) bool {
		if strings.ToLower(edges[i].From) != strings.ToLower(edges[j].From) {
			return strings.ToLower(edges[i].From) < strings.ToLower(edges[j].From)
		}
		return strings.ToLower(edges[i].To) < strings.ToLower(edges[j].To)
	})

	return MembershipGraph{Nodes: nodes, Edges: edges}
}

func RenderMembershipGraph(g MembershipGraph, format GraphFormat) (string, error) {
	switch format {
	case GraphFormatGraphviz:
		return renderGraphviz(g), nil
	case GraphFormatMermaid:
		return renderMermaid(g, false), nil
	case GraphFormatMermaidELK:
		return renderMermaid(g, true), nil
	default:
		return "", fmt.Errorf("unsupported graph format %q", format)
	}
}

func escapeDOT(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\r", " ",
		"\n", " ",
	)
	return r.Replace(s)
}

func graphvizStyle(typ GraphObjectType) (color, shape string) {
	switch typ {
	case GraphObjectGroup:
		return "#b86367", "box"
	case GraphObjectBuiltinGroup:
		return "#8bc1d6", "component"
	case GraphObjectServiceAccount:
		return "#77c98d", "parallelogram"
	case GraphObjectPerson:
		return "#af8bd6", "ellipse"
	default:
		return "#cccccc", "box"
	}
}

func renderGraphviz(g MembershipGraph) string {
	var b strings.Builder
	b.WriteString("digraph {\n")
	b.WriteString("  rankdir=\"RL\"\n")
	for _, n := range g.Nodes {
		color, shape := graphvizStyle(n.Type)
		id := escapeDOT(n.ID)
		label := escapeDOT(n.Label)
		fmt.Fprintf(&b, "  \"%s\" [label=\"%s\", color=\"%s\", shape=%s];\n", id, label, color, shape)
	}
	for _, e := range g.Edges {
		fmt.Fprintf(&b, "  \"%s\" -> \"%s\";\n", escapeDOT(e.From), escapeDOT(e.To))
	}
	b.WriteString("}\n")
	return b.String()
}

func mermaidClass(typ GraphObjectType) string {
	switch typ {
	case GraphObjectGroup:
		return "groupClass"
	case GraphObjectBuiltinGroup:
		return "builtInGroupClass"
	case GraphObjectServiceAccount:
		return "serviceAccountClass"
	case GraphObjectPerson:
		return "personClass"
	default:
		return "groupClass"
	}
}

func sanitizeMermaidID(raw string) string {
	var b strings.Builder
	b.WriteString("n_")
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func escapeMermaidLabel(s string) string {
	r := strings.NewReplacer(
		`"`, "&quot;",
		"\r", " ",
		"\n", " ",
	)
	return r.Replace(s)
}

func renderMermaid(g MembershipGraph, elk bool) string {
	var b strings.Builder
	if elk {
		b.WriteString("%%{init: {\"flowchart\": {\"defaultRenderer\": \"elk\"}} }%%\n")
	}
	b.WriteString("graph RL\n")
	b.WriteString("  classDef groupClass fill:#f9f,stroke:#333,stroke-width:4px,stroke-dasharray: 5 5\n")
	b.WriteString("  classDef builtInGroupClass fill:#bbf,stroke:#f66,stroke-width:2px,color:#fff,stroke-dasharray: 5 5\n")
	b.WriteString("  classDef serviceAccountClass fill:#f9f,stroke:#333,stroke-width:4px\n")
	b.WriteString("  classDef personClass fill:#bbf,stroke:#f66,stroke-width:2px,color:#fff\n")

	idMap := make(map[string]string, len(g.Nodes))
	used := make(map[string]bool, len(g.Nodes))
	for _, n := range g.Nodes {
		base := sanitizeMermaidID(n.ID)
		mid := base
		for suffix := 1; used[mid]; suffix++ {
			mid = fmt.Sprintf("%s_%d", base, suffix)
		}
		used[mid] = true
		idMap[n.ID] = mid
		fmt.Fprintf(&b, "  %s[\"%s\"]:::%s\n", mid, escapeMermaidLabel(n.Label), mermaidClass(n.Type))
	}
	for _, e := range g.Edges {
		fromID, okFrom := idMap[e.From]
		toID, okTo := idMap[e.To]
		if !okFrom || !okTo {
			continue
		}
		fmt.Fprintf(&b, "  %s --> %s\n", fromID, toID)
	}
	return b.String()
}
