package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// claimsFromMap builds claims from raw OIDC claim names. Numbers may be ints, whole
// floats or digit strings; ref_protected may be a bool or "true"/"false". Unknown keys
// are an error so a typo in a case cannot silently weaken it.
func claimsFromMap(m map[string]any) (core.Claims, error) {
	var c core.Claims
	strs := map[string]*string{
		"iss": &c.Issuer, "aud": &c.Audience, "jti": &c.JTI, "repository": &c.Repository,
		"ref": &c.Ref, "job_workflow_ref": &c.JobWorkflowRef, "job_workflow_sha": &c.JobWorkflowSHA,
		"workflow_ref": &c.WorkflowRef, "event_name": &c.EventName, "environment": &c.Environment,
		"runner_environment": &c.RunnerEnvironment, "sha": &c.SHA, "run_id": &c.RunID,
		"run_attempt": &c.RunAttempt, "actor": &c.Actor,
	}
	nums := map[string]*int64{
		"repository_owner_id": &c.RepositoryOwnerID, "repository_id": &c.RepositoryID, "actor_id": &c.ActorID,
	}
	for k, v := range m {
		switch {
		case strs[k] != nil:
			s, ok := v.(string)
			if !ok {
				return c, fmt.Errorf("claim %s must be a string", k)
			}
			*strs[k] = s
		case nums[k] != nil:
			n, err := toInt(v)
			if err != nil {
				return c, fmt.Errorf("claim %s: %w", k, err)
			}
			*nums[k] = n
		case k == "ref_protected":
			switch t := v.(type) {
			case bool:
				c.RefProtected = t
			case string:
				if t != "true" && t != "false" {
					return c, fmt.Errorf("claim ref_protected must be true or false, got %q", t)
				}
				c.RefProtected = t == "true"
			default:
				return c, fmt.Errorf("claim ref_protected must be a bool")
			}
		default:
			return c, fmt.Errorf("unknown claim %q", k)
		}
	}
	return c, nil
}

func toInt(v any) (int64, error) {
	switch t := v.(type) {
	case int:
		return int64(t), nil
	case int64:
		return t, nil
	case uint64:
		if t > math.MaxInt64 {
			return 0, fmt.Errorf("number out of range")
		}
		return int64(t), nil
	case float64:
		if t != math.Trunc(t) || math.Abs(t) > 1<<53 {
			return 0, fmt.Errorf("not a whole number: %v", t)
		}
		return int64(t), nil
	case string:
		n, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("not a number: %q", t)
		}
		return n, nil
	}
	return 0, fmt.Errorf("not a number")
}

// ClaimsFromJSON reads a claims.json file with the same rules as a policy case.
func ClaimsFromJSON(data []byte) (core.Claims, error) {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return core.Claims{}, err
	}
	return claimsFromMap(m)
}
