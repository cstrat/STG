package tunnel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheck(t *testing.T) {
	// Response shapes as served by speed.fortisase.com/ip_info.
	cases := []struct {
		name, body          string
		status              int
		state, pop, ip, isp string
	}{
		{"down", `{"as":"64500","as name":"EXAMPLE-AS - Example ISP, AU","ip":"203.0.113.10","latitude":-33.8,"longitude":151.2,"sase_pop":null}`, 200, Down, "", "203.0.113.10", "EXAMPLE-AS - Example ISP, AU"},
		{"up", `{"as":"1","as name":"Fortinet","ip":"198.51.100.20","sase_pop":"SYD-F3"}`, 200, Up, "SYD-F3", "198.51.100.20", "Fortinet"},
		{"empty pop", `{"ip":"1.2.3.4","sase_pop":""}`, 200, Down, "", "1.2.3.4", ""},
		{"field missing", `{"ip":"1.2.3.4"}`, 200, Unknown, "", "", ""},
		{"not json", `<html>blocked</html>`, 200, Unknown, "", "", ""},
		{"server error", `{}`, 503, Unknown, "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				fmt.Fprint(w, c.body)
			}))
			defer srv.Close()
			cfg := DefaultConfig()
			cfg.URL = srv.URL
			st := Check(context.Background(), cfg)
			if st.State != c.state || st.PoP != c.pop || st.IP != c.ip || st.ISP != c.isp {
				t.Errorf("got %+v", st)
			}
			if (st.State == Unknown) != (st.Error != "") {
				t.Errorf("error text should accompany unknown only: %+v", st)
			}
		})
	}
	if st := Check(context.Background(), Config{}); st.State != "" || st.Label() != "" {
		t.Errorf("disabled check: %+v", st)
	}
	if st := Check(context.Background(), Config{URL: "http://127.0.0.1:1/", PoPField: "x"}); st.State != Unknown {
		t.Errorf("unreachable: %+v", st)
	}
	if l := (Status{State: Up, PoP: "SYD-F3"}).Label(); l != "up (SYD-F3)" {
		t.Errorf("label: %q", l)
	}
}
