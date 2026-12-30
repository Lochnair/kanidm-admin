package domain

import (
	"strings"
	"testing"
)

func TestParseGraphFormat(t *testing.T) {
	cases := []struct {
		in      string
		want    GraphFormat
		wantExt string
		wantErr bool
	}{
		{"", GraphFormatGraphviz, ".dot", false},
		{"graphviz", GraphFormatGraphviz, ".dot", false},
		{"GRAPHVIZ", GraphFormatGraphviz, ".dot", false},
		{"mermaid", GraphFormatMermaid, ".mmd", false},
		{"mermaid-elk", GraphFormatMermaidELK, ".mmd", false},
		{"svg", "", "", true},
	}
	for _, tc := range cases {
		got, err := ParseGraphFormat(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("ParseGraphFormat(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if !tc.wantErr {
			if got != tc.want {
				t.Fatalf("ParseGraphFormat(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if got.FileExtension() != tc.wantExt {
				t.Fatalf("FileExtension(%q) = %q, want %q", got, got.FileExtension(), tc.wantExt)
			}
		}
	}
}

func TestParseGraphFilters(t *testing.T) {
	all, err := ParseGraphFilters(nil)
	if err != nil || len(all) != 4 {
		t.Fatalf("ParseGraphFilters(nil) = %v, %v", all, err)
	}
	sub, err := ParseGraphFilters([]string{"person", "group", "person"})
	if err != nil {
		t.Fatalf("ParseGraphFilters subset err = %v", err)
	}
	if len(sub) != 2 || sub[0] != GraphObjectGroup || sub[1] != GraphObjectPerson {
		t.Fatalf("unexpected canonical subset: %v", sub)
	}
	if _, err := ParseGraphFilters([]string{"bogus"}); err == nil {
		t.Fatal("expected error for unknown filter")
	}
}

func TestBuildAndRenderMembershipGraph(t *testing.T) {
	groups := []Group{
		{
			ID:      "00000000-0000-0000-0000-000000000001",
			Name:    "idm_admins",
			Members: []string{"devs@example.com", "alice@example.com"},
			Attrs:   map[string][]string{"spn": {"idm_admins@example.com"}, "class": {"group", "object"}},
		},
		{
			ID:      "11111111-1111-1111-1111-111111111111",
			Name:    "devs",
			Members: []string{"bob", "cccccccc-cccc-cccc-cccc-cccccccccccc"},
			Attrs:   map[string][]string{"spn": {"devs@example.com"}, "class": {"group", "object"}},
		},
	}
	people := []Person{
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Name: "alice", SPN: "alice@example.com"},
		{ID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", Name: "bob", SPN: "bob@example.com"},
	}
	sas := []ServiceAccount{
		{ID: "cccccccc-cccc-cccc-cccc-cccccccccccc", Name: "svc_ci", SPN: "svc_ci@example.com"},
	}

	g := BuildMembershipGraph(groups, people, sas, nil)
	if len(g.Nodes) != 5 {
		t.Fatalf("nodes = %d, want 5: %+v", len(g.Nodes), g.Nodes)
	}
	if len(g.Edges) != 4 {
		t.Fatalf("edges = %d, want 4: %+v", len(g.Edges), g.Edges)
	}

	dot, err := RenderMembershipGraph(g, GraphFormatGraphviz)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`digraph {`,
		`rankdir="RL"`,
		`"devs@example.com" [label="devs@example.com", color="#b86367", shape=box];`,
		`"idm_admins@example.com" [label="idm_admins@example.com", color="#8bc1d6", shape=component];`,
		`"svc_ci@example.com" [label="svc_ci@example.com", color="#77c98d", shape=parallelogram];`,
		`"alice@example.com" [label="alice@example.com", color="#af8bd6", shape=ellipse];`,
		`"devs@example.com" -> "bob@example.com";`,
		`"devs@example.com" -> "svc_ci@example.com";`,
		`"idm_admins@example.com" -> "alice@example.com";`,
		`"idm_admins@example.com" -> "devs@example.com";`,
	} {
		if !strings.Contains(dot, want) {
			t.Fatalf("DOT missing %q:\n%s", want, dot)
		}
	}

	// Deterministic even when input order is reversed.
	gRev := BuildMembershipGraph([]Group{groups[1], groups[0]}, []Person{people[1], people[0]}, sas, nil)
	dotRev, err := RenderMembershipGraph(gRev, GraphFormatGraphviz)
	if err != nil {
		t.Fatal(err)
	}
	if dot != dotRev {
		t.Fatalf("DOT output is not deterministic:\n%s\nvs\n%s", dot, dotRev)
	}

	// Mermaid and Mermaid ELK.
	mmd, err := RenderMembershipGraph(g, GraphFormatMermaid)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mmd, "defaultRenderer") {
		t.Fatalf("plain mermaid should not contain ELK init header:\n%s", mmd)
	}
	for _, want := range []string{
		"graph RL",
		"classDef groupClass",
		"classDef builtInGroupClass",
		"classDef serviceAccountClass",
		"classDef personClass",
		`["devs@example.com"]:::groupClass`,
		`["idm_admins@example.com"]:::builtInGroupClass`,
		`["svc_ci@example.com"]:::serviceAccountClass`,
		`["alice@example.com"]:::personClass`,
		"-->",
	} {
		if !strings.Contains(mmd, want) {
			t.Fatalf("Mermaid missing %q:\n%s", want, mmd)
		}
	}

	elk, err := RenderMembershipGraph(g, GraphFormatMermaidELK)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(elk, "%%{init: {\"flowchart\": {\"defaultRenderer\": \"elk\"}} }%%\ngraph RL\n") {
		t.Fatalf("Mermaid ELK missing init header:\n%s", elk)
	}

	// Filtered graph: only custom groups and people.
	filtered := BuildMembershipGraph(groups, people, sas, []GraphObjectType{GraphObjectGroup, GraphObjectPerson})
	if len(filtered.Nodes) != 3 {
		t.Fatalf("filtered nodes = %d, want 3: %+v", len(filtered.Nodes), filtered.Nodes)
	}
	if len(filtered.Edges) != 1 || filtered.Edges[0].From != "devs@example.com" || filtered.Edges[0].To != "bob@example.com" {
		t.Fatalf("unexpected filtered edges: %+v", filtered.Edges)
	}
}

func TestGraphEscaping(t *testing.T) {
	groups := []Group{
		{
			ID:      "11111111-1111-1111-1111-111111111111",
			Name:    `evil"group\name`,
			Members: []string{"alice\n@example.com"},
		},
	}
	people := []Person{
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Name: "alice\n@example.com"},
	}
	g := BuildMembershipGraph(groups, people, nil, nil)

	dot, err := RenderMembershipGraph(g, GraphFormatGraphviz)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dot, `evil\"group\\name`) {
		t.Fatalf("DOT did not escape quotes/backslashes:\n%s", dot)
	}
	if strings.Contains(dot, "alice\n@example.com") {
		t.Fatalf("DOT did not strip newline:\n%s", dot)
	}

	mmd, err := RenderMembershipGraph(g, GraphFormatMermaid)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mmd, `evil&quot;group\name`) {
		t.Fatalf("Mermaid did not escape quotes in label:\n%s", mmd)
	}
}

func TestMermaidIDsAreGloballyUnique(t *testing.T) {
	// These three node IDs sanitize to n_a_b, n_a_b, and n_a_b_1 respectively.
	// The second node takes n_a_b_1, so the third node must not collide with it.
	g := MembershipGraph{
		Nodes: []GraphNode{
			{ID: "a.b", Label: "a.b", Type: GraphObjectGroup},
			{ID: "a-b", Label: "a-b", Type: GraphObjectGroup},
			{ID: "a_b_1", Label: "a_b_1", Type: GraphObjectGroup},
		},
		Edges: []GraphEdge{
			{From: "a.b", To: "a-b"},
			{From: "a-b", To: "a_b_1"},
		},
	}

	mmd, err := RenderMembershipGraph(g, GraphFormatMermaid)
	if err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	for _, line := range strings.Split(mmd, "\n") {
		trimmed := strings.TrimSpace(line)
		idx := strings.Index(trimmed, `["`)
		if idx <= 0 {
			continue
		}
		id := trimmed[:idx]
		if seen[id] {
			t.Fatalf("duplicate Mermaid node ID %q in:\n%s", id, mmd)
		}
		seen[id] = true
	}
	if len(seen) != 3 {
		t.Fatalf("expected 3 distinct Mermaid node IDs, got %d (%v) in:\n%s", len(seen), seen, mmd)
	}
}

func TestBuildMembershipGraphIncludesDynmemberWithoutDuplicates(t *testing.T) {
	groups := []Group{
		{
			ID:      "00000000-0000-0000-0000-000000000010",
			Name:    "idm_all_persons",
			Members: []string{"alice@example.com"},
			Attrs: map[string][]string{
				"spn":       {"idm_all_persons@example.com"},
				"class":     {"object", "group", "dyngroup"},
				"member":    {"alice@example.com"},
				"dynmember": {"alice@example.com", "bob@example.com"},
			},
		},
	}
	people := []Person{
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Name: "alice", SPN: "alice@example.com"},
		{ID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", Name: "bob", SPN: "bob@example.com"},
	}

	g := BuildMembershipGraph(groups, people, nil, nil)
	if len(g.Edges) != 2 {
		t.Fatalf("expected 2 deduplicated edges, got %d: %+v", len(g.Edges), g.Edges)
	}
	want := []GraphEdge{
		{From: "idm_all_persons@example.com", To: "alice@example.com"},
		{From: "idm_all_persons@example.com", To: "bob@example.com"},
	}
	for i := range want {
		if g.Edges[i] != want[i] {
			t.Fatalf("edge[%d] = %+v, want %+v", i, g.Edges[i], want[i])
		}
	}
}
