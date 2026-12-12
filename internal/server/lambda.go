package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"unicode/utf8"
)

// Lambda payloads are capped at 6 MiB; leave headroom for the event envelope.
const maxEventBytes = 8 << 20

type lambdaEvent struct {
	RawPath         string            `json:"rawPath"`
	RawQueryString  string            `json:"rawQueryString"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	IsBase64Encoded bool              `json:"isBase64Encoded"`
	RequestContext  struct {
		HTTP struct {
			Method   string `json:"method"`
			SourceIP string `json:"sourceIp"`
		} `json:"http"`
	} `json:"requestContext"`
}

type lambdaResponse struct {
	StatusCode      int               `json:"statusCode"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	IsBase64Encoded bool              `json:"isBase64Encoded"`
}

// ServeLambda runs the Lambda Runtime API loop until ctx ends, serving API Gateway HTTP API
// v2 events through h.
func ServeLambda(ctx context.Context, h http.Handler) error {
	api := os.Getenv("AWS_LAMBDA_RUNTIME_API")
	if api == "" {
		return errors.New("AWS_LAMBDA_RUNTIME_API is not set")
	}
	base := "http://" + api + "/2018-06-01/runtime/invocation/"
	hc := &http.Client{}
	for ctx.Err() == nil {
		id, payload, err := nextInvocation(ctx, hc, base)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		out, err := invoke(ctx, h, payload)
		path, body := id+"/response", out
		if err != nil {
			path, body = id+"/error", errorPayload(err)
		}
		if err := post(ctx, hc, base+path, body); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
	return nil
}

func nextInvocation(ctx context.Context, hc *http.Client, base string) (string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"next", nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("runtime api next: status %d", resp.StatusCode)
	}
	id := resp.Header.Get("Lambda-Runtime-Aws-Request-Id")
	if id == "" || strings.ContainsAny(id, "/?#") {
		return "", nil, errors.New("runtime api next: bad request id")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxEventBytes))
	return id, b, err
}

func post(ctx context.Context, hc *http.Client, url string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("runtime api post: status %d", resp.StatusCode)
	}
	return nil
}

func errorPayload(err error) []byte {
	b, _ := json.Marshal(map[string]string{"errorType": "InvalidEvent", "errorMessage": err.Error()})
	return b
}

// recorder is a minimal http.ResponseWriter that buffers the response.
type recorder struct {
	status int
	header http.Header
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.body.Write(b)
}

func invoke(ctx context.Context, h http.Handler, payload []byte) (out []byte, err error) {
	var ev lambdaEvent
	if err := json.Unmarshal(payload, &ev); err != nil {
		return nil, errors.New("event is not a valid API Gateway v2 payload")
	}
	body := []byte(ev.Body)
	if ev.IsBase64Encoded {
		if body, err = base64.StdEncoding.DecodeString(ev.Body); err != nil {
			return nil, errors.New("event body is not valid base64")
		}
	}
	target := ev.RawPath
	if target == "" || !strings.HasPrefix(target, "/") {
		return nil, errors.New("event has no rawPath")
	}
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return nil, errors.New("event rawPath is invalid")
	}
	u.RawQuery = ev.RawQueryString
	method := ev.RequestContext.HTTP.Method
	if method == "" {
		return nil, errors.New("event has no http method")
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("event request is invalid")
	}
	req.RemoteAddr = ev.RequestContext.HTTP.SourceIP
	for k, v := range ev.Headers {
		req.Header.Set(k, v)
	}
	req.Host = ev.Headers["host"]
	req.ContentLength = int64(len(body))

	rec := &recorder{header: http.Header{}}
	defer func() {
		// A panicking handler must not kill the runtime loop mid-invocation.
		if p := recover(); p != nil {
			out, err = nil, errors.New("handler panic")
		}
	}()
	h.ServeHTTP(rec, req)
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	resp := lambdaResponse{StatusCode: rec.status, Headers: map[string]string{}}
	for k, vs := range rec.header {
		resp.Headers[k] = strings.Join(vs, ", ")
	}
	if utf8.Valid(rec.body.Bytes()) {
		resp.Body = rec.body.String()
	} else {
		resp.Body = base64.StdEncoding.EncodeToString(rec.body.Bytes())
		resp.IsBase64Encoded = true
	}
	return json.Marshal(resp)
}
