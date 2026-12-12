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
