package proxmox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

type apiCall struct {
	method string
	path   string
	body   neturl.Values
}

// fakeProxmox records the requests the plugin sends and answers them with success.
type fakeProxmox struct {
	mu    sync.Mutex
	calls []apiCall
}

func (f *fakeProxmox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body, _ := neturl.ParseQuery(string(raw))

	f.mu.Lock()
	f.calls = append(f.calls, apiCall{method: r.Method, path: r.URL.Path, body: body})
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/token/"):
		_, _ = w.Write([]byte(`{"data":{"value":"secret"}}`))
	case r.Method == http.MethodGet:
		_, _ = w.Write([]byte(`{"data":{"enable":1}}`))
	default:
		_, _ = w.Write([]byte(`{"data":null}`))
	}
}

// last returns the most recent request made with the given method.
func (f *fakeProxmox) last(t *testing.T, method string) apiCall {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()

	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].method == method {
			return f.calls[i]
		}
	}
	t.Fatalf("no %s request was sent to Proxmox", method)
	return apiCall{}
}

func getFakeProxmoxBackend(t *testing.T) (*proxmoxBackend, logical.Storage, *fakeProxmox) {
	t.Helper()

	fake := &fakeProxmox{}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	b, s := getTestBackend(t)
	require.NoError(t, testConfigCreate(b, s, map[string]interface{}{
		"user":         user,
		"realm":        realm,
		"token_id":     token_id,
		"token_secret": token_secret,
		"proxmox_url":  server.URL + "/api2/json",
	}))

	return b, s, fake
}

func handle(t *testing.T, b *proxmoxBackend, req *logical.Request) *logical.Response {
	t.Helper()

	resp, err := b.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	if resp != nil {
		require.NoError(t, resp.Error())
	}
	return resp
}

func writeRole(t *testing.T, b *proxmoxBackend, s logical.Storage, op logical.Operation, data map[string]interface{}) {
	t.Helper()
	handle(t, b, &logical.Request{Operation: op, Path: "role/ci", Storage: s, Data: data})
}

func issue(t *testing.T, b *proxmoxBackend, s logical.Storage) *logical.Secret {
	t.Helper()

	resp := handle(t, b, &logical.Request{Operation: logical.ReadOperation, Path: "creds/ci", Storage: s})
	require.NotNil(t, resp)
	require.NotNil(t, resp.Secret)
	resp.Secret.IssueTime = time.Now()
	return resp.Secret
}

func requireExpiry(t *testing.T, call apiCall, ttl time.Duration) {
	t.Helper()

	expire, err := strconv.ParseInt(call.body.Get("expire"), 10, 64)
	require.NoError(t, err)
	require.InDelta(t, time.Now().Add(ttl).Unix(), expire, 5)
}

func TestRevokeAndRenewUseTheIssuingUser(t *testing.T) {
	b, s, fake := getFakeProxmoxBackend(t)
	writeRole(t, b, s, logical.CreateOperation, map[string]interface{}{
		"user": "alice", "realm": "pve", "ttl": 300,
		"privilege_separation": true, "acl_path": "/vms/100", "acl_roles": "PVEVMAdmin",
	})
	secret := issue(t, b, s)
	tokenPath := "/api2/json/access/users/alice@pve/token/" + secret.InternalData["token_id"].(string)

	writeRole(t, b, s, logical.UpdateOperation, map[string]interface{}{
		"user": "bob", "privilege_separation": false,
	})

	handle(t, b, &logical.Request{Operation: logical.RenewOperation, Storage: s, Secret: secret})
	renew := fake.last(t, http.MethodPut)
	require.Equal(t, tokenPath, renew.path)
	require.Equal(t, "1", renew.body.Get("privsep"))

	handle(t, b, &logical.Request{Operation: logical.DeleteOperation, Path: "role/ci", Storage: s})
	handle(t, b, &logical.Request{Operation: logical.RevokeOperation, Storage: s, Secret: secret})
	require.Equal(t, tokenPath, fake.last(t, http.MethodDelete).path)
}

func TestRevokeLeaseWithoutRecordedUser(t *testing.T) {
	b, s, fake := getFakeProxmoxBackend(t)
	writeRole(t, b, s, logical.CreateOperation, map[string]interface{}{"user": "alice", "realm": "pve"})
	secret := issue(t, b, s)
	for _, key := range []string{"user", "realm", "privilege_separation"} {
		delete(secret.InternalData, key)
	}

	handle(t, b, &logical.Request{Operation: logical.RevokeOperation, Storage: s, Secret: secret})
	require.Contains(t, fake.last(t, http.MethodDelete).path, "/access/users/alice@pve/token/")
}

func TestTokenExpiryFollowsLeaseTTL(t *testing.T) {
	defaultTTL := logical.TestSystemView().DefaultLeaseTTL()

	for name, tc := range map[string]struct {
		role map[string]interface{}
		want time.Duration
	}{
		"no role ttl":   {map[string]interface{}{}, defaultTTL},
		"role ttl":      {map[string]interface{}{"ttl": 300}, 300 * time.Second},
		"only max_ttl":  {map[string]interface{}{"max_ttl": 60}, time.Minute},
		"ttl and limit": {map[string]interface{}{"ttl": 60, "max_ttl": 600}, time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			b, s, fake := getFakeProxmoxBackend(t)
			tc.role["user"], tc.role["realm"] = "alice", "pve"
			writeRole(t, b, s, logical.CreateOperation, tc.role)

			secret := issue(t, b, s)
			require.Equal(t, tc.want, secret.TTL)
			requireExpiry(t, fake.last(t, http.MethodPost), tc.want)

			handle(t, b, &logical.Request{Operation: logical.RenewOperation, Storage: s, Secret: secret})
			requireExpiry(t, fake.last(t, http.MethodPut), tc.want)
		})
	}
}

func TestReadConfigBeforeWrite(t *testing.T) {
	b, s := getTestBackend(t)

	resp := handle(t, b, &logical.Request{Operation: logical.ReadOperation, Path: "config", Storage: s})
	require.Nil(t, resp)
}
