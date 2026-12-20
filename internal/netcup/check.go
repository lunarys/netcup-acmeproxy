package netcup

import (
	"context"
	"fmt"
)

// ZoneProblem is a configured domain the backend will not be able to serve.
type ZoneProblem struct {
	Domain  string
	Problem string
}

// CheckZones resolves each domain against the netcup account and reports
// those that have no zone there, whose zone is not on CloudDNS, or that could
// not be checked. The result is meant for warnings: a netcup outage must not
// keep the proxy from starting.
func CheckZones(ctx context.Context, api API, domains []string) []ZoneProblem {
	var problems []ZoneProblem
	for _, domain := range domains {
		d, err := api.ResolveDomain(ctx, domain)
		switch {
		case err != nil:
			problems = append(problems, ZoneProblem{domain, fmt.Sprintf("no usable zone found: %v", err)})
		case !d.IsDnsManaged:
			problems = append(problems, ZoneProblem{domain, fmt.Sprintf("zone %q is not on netcup CloudDNS", d.Fqdn)})
		}
	}
	return problems
}
