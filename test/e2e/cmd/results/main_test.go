package main

import (
	"strings"
	"testing"
)

func TestCollect(t *testing.T) {
	in := `{"Action":"run","Test":"TestInProcess/A-05"}
{"Action":"output","Test":"TestInProcess/A-05","Output":"x"}
{"Action":"pass","Test":"TestInProcess/A-05"}
{"Action":"fail","Test":"TestInProcess/flow-deps"}
{"Action":"pass","Test":"TestInProcess"}
{"Action":"pass","Test":"TestInProcess/A-13"}
not json
`
	got, err := collect(strings.NewReader(in), "abc")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != (result{"identity-broker/A-05", "pass", "abc", ""}) || got[1].Result != "fail" ||
		got[1].TestID != "identity-broker/flow-deps" {
		t.Fatalf("%+v", got)
	}
	if verdict(0, 0) == nil || verdict(3, 1) == nil || verdict(3, 0) != nil {
		t.Fatal("verdict")
	}
}

func TestMissing(t *testing.T) {
	var res []result
	for _, id := range expected() {
		res = append(res, result{TestID: id, Result: "pass"})
	}
	if len(res) != 39+5+7+5 {
		t.Fatalf("%d expected ids", len(res))
	}
	if m := missing(res); len(m) != 0 {
		t.Fatalf("missing %v", m)
	}
	if m := missing(res[1:]); len(m) != 1 || m[0] != "identity-broker/A-01" {
		t.Fatalf("missing %v", m)
	}
	for _, id := range expected() {
		if id == "identity-broker/A-22" || id == "identity-broker/A-38" {
			t.Fatalf("%s must not be expected", id)
		}
	}
}

func TestComposeSuite(t *testing.T) {
	in := `{"Action":"pass","Test":"TestComposeAWS/healthz"}
{"Action":"fail","Test":"TestComposeGCP/webhook"}
{"Action":"pass","Test":"TestComposeAWS"}
{"Action":"pass","Test":"TestInProcess/A-01"}
`
	su := composeSuite([]string{"aws", "gcp"})
	got, err := collectWith(strings.NewReader(in), "abc", su)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].TestID != "identity-broker/compose-aws/healthz" || got[1].TestID != "identity-broker/compose-gcp/webhook" || got[1].Result != "fail" {
		t.Fatalf("%+v", got)
	}
	if n := len(su.expected); n != 2*len(composeSteps) {
		t.Fatalf("%d expected ids", n)
	}
	if m := missingFrom(got, su.expected); len(m) != 2*len(composeSteps)-2 {
		t.Fatalf("missing %v", m)
	}
}
