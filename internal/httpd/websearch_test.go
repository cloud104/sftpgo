// Copyright (C) 2024 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package httpd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sftpgo/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/drakkan/sftpgo/v2/internal/common"
	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/jwt"
	"github.com/drakkan/sftpgo/v2/internal/util"
)

func TestParseWebClientSearchQuery(t *testing.T) {
	q := parseWebClientSearchQuery("appserver.ini")
	assert.False(t, q.caseSensitive)
	assert.Empty(t, q.conditions)
	assert.Equal(t, []string{"appserver.ini"}, q.terms)
	assert.True(t, q.matches("APPSERVER.INI", false))
	assert.True(t, q.matches("x-appserver.ini.bak", false))
	assert.False(t, q.matches("other.txt", false))
	// substring match applies to directories too when no type filter is set
	assert.True(t, q.matches("appserver.ini.d", true))

	// multiple terms are OR
	q = parseWebClientSearchQuery("foo bar")
	assert.True(t, q.matches("has-foo", false))
	assert.True(t, q.matches("has-bar", false))
	assert.False(t, q.matches("baz", false))

	// quoted value is a single exact term
	q = parseWebClientSearchQuery(`"foo bar"`)
	assert.Equal(t, []string{"foo bar"}, q.terms)
	assert.True(t, q.matches("a foo bar b", false))
	assert.False(t, q.matches("foo", false))

	// case:sensitive token
	q = parseWebClientSearchQuery("case:sensitive Foo")
	assert.True(t, q.caseSensitive)
	assert.True(t, q.matches("xFoo", false))
	assert.False(t, q.matches("xfoo", false))

	// type:image matches by mimetype prefix, excludes directories
	q = parseWebClientSearchQuery("type:image")
	assert.Empty(t, q.terms)
	assert.Len(t, q.conditions, 1)
	assert.True(t, q.hasFilters())
	assert.True(t, q.matches("logo.jpg", false))
	assert.True(t, q.matches("logo.PNG", false))
	assert.False(t, q.matches("doc.pdf", false))
	assert.False(t, q.matches("logo.jpg", true)) // dir never matches with type filter

	// type:music is an alias for audio
	q = parseWebClientSearchQuery("type:music")
	assert.True(t, q.matches("song.mp3", false))
	assert.False(t, q.matches("movie.mp4", false))

	// unknown type token matches the exact extension
	q = parseWebClientSearchQuery("type:pdf")
	assert.True(t, q.matches("doc.pdf", false))
	assert.False(t, q.matches("doc.pdfx", false))

	// type + term combine as AND
	q = parseWebClientSearchQuery("type:image logo")
	assert.True(t, q.matches("login_logo.jpg", false))
	assert.False(t, q.matches("other.jpg", false))
	assert.False(t, q.matches("logo.pdf", false))

	// multiple types are OR between them
	q = parseWebClientSearchQuery("type:image type:pdf")
	assert.True(t, q.matches("a.jpg", false))
	assert.True(t, q.matches("a.pdf", false))
	assert.False(t, q.matches("a.mp3", false))

	// a bare "type:" token does not match the type regexp and is kept as a
	// literal term
	q = parseWebClientSearchQuery("type:")
	assert.Empty(t, q.conditions)
	assert.Equal(t, []string{"type:"}, q.terms)

	// unbalanced quotes fall back to whitespace-separated terms
	q = parseWebClientSearchQuery(`"foo bar`)
	assert.Equal(t, []string{`"foo`, "bar"}, q.terms)

	// case:insensitive token keeps the default case handling
	q = parseWebClientSearchQuery("case:insensitive FOO")
	assert.False(t, q.caseSensitive)
	assert.True(t, q.matches("xfoo", false))

	// uppercase query without tokens is lowered too
	q = parseWebClientSearchQuery("FOO")
	assert.True(t, q.matches("xfoo", false))

	// empty and whitespace-only queries have no terms and no conditions
	q = parseWebClientSearchQuery("   ")
	assert.False(t, q.hasFilters())
	q = parseWebClientSearchQuery("x")
	assert.True(t, q.hasFilters())
}

func newSearchTestConnection(t *testing.T, permissions map[string][]string) *Connection {
	t.Helper()
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "config", "broker"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "logs"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "private"), 0o755))
	for _, f := range []string{
		"config/appserver.ini",
		"config/broker/appserver.ini",
		"config/broker/logo.jpg",
		"logs/app.log",
		"private/secret.ini",
		"top.pdf",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(home, f), []byte("x"), 0o644))
	}
	if permissions == nil {
		permissions = map[string][]string{"/": {dataprovider.PermAny}}
	}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    "searchtest",
			HomeDir:     home,
			Status:      1,
			Permissions: permissions,
		},
	}
	user.FsConfig.Provider = sdk.LocalFilesystemProvider
	baseConn := common.NewBaseConnection("searchtest-id", common.ProtocolHTTP, "", "", user)
	return &Connection{BaseConnection: baseConn}
}

func TestSearchUserFilesWalk(t *testing.T) {
	conn := newSearchTestConnection(t, nil)
	ctx := context.Background()

	// recursive from root, name substring, dirs included
	results, truncated, err := searchUserFiles(ctx, conn, "/", parseWebClientSearchQuery("appserver"), webClientSearchMaxResults)
	require.NoError(t, err)
	assert.False(t, truncated)
	paths := make([]string, 0, len(results))
	for _, res := range results {
		paths = append(paths, res.Path)
	}
	assert.ElementsMatch(t, []string{"config/appserver.ini", "config/broker/appserver.ini"}, paths)

	// scoped to a subdirectory: paths relative to the scope
	results, _, err = searchUserFiles(ctx, conn, "/config", parseWebClientSearchQuery("appserver"), webClientSearchMaxResults)
	require.NoError(t, err)
	paths = paths[:0]
	for _, res := range results {
		paths = append(paths, res.Path)
	}
	assert.ElementsMatch(t, []string{"appserver.ini", "broker/appserver.ini"}, paths)

	// type filter excludes directories and non-matching extensions
	results, _, err = searchUserFiles(ctx, conn, "/", parseWebClientSearchQuery("type:image"), webClientSearchMaxResults)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "config/broker/logo.jpg", results[0].Path)
	assert.False(t, results[0].Dir)

	// dir entries match plain terms
	results, _, err = searchUserFiles(ctx, conn, "/", parseWebClientSearchQuery("broker"), webClientSearchMaxResults)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.True(t, results[0].Dir)

	// nonexistent scope surfaces the error (handler maps it to 404)
	_, _, err = searchUserFiles(ctx, conn, "/nope", parseWebClientSearchQuery("x"), webClientSearchMaxResults)
	assert.Error(t, err)
}

func TestSearchUserFilesPermissions(t *testing.T) {
	// list permission denied on /private: subtree silently pruned
	conn := newSearchTestConnection(t, map[string][]string{
		"/":        {dataprovider.PermAny},
		"/private": {dataprovider.PermDownload},
	})
	results, truncated, err := searchUserFiles(context.Background(), conn, "/", parseWebClientSearchQuery("secret"), webClientSearchMaxResults)
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Empty(t, results)

	// scope itself without list permission: error (handler maps to 403)
	_, _, err = searchUserFiles(context.Background(), conn, "/private", parseWebClientSearchQuery("secret"), webClientSearchMaxResults)
	assert.Error(t, err)
}

func TestSearchUserFilesLimits(t *testing.T) {
	conn := newSearchTestConnection(t, nil)

	// max results: ".ini" matches 3 files, cap at 2
	results, truncated, err := searchUserFiles(context.Background(), conn, "/", parseWebClientSearchQuery(".ini"), 2)
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.Len(t, results, 2)

	// canceled context: the walk stops before listing anything, truncated
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results, truncated, err = searchUserFiles(ctx, conn, "/", parseWebClientSearchQuery(".ini"), webClientSearchMaxResults)
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.Empty(t, results)
}

func TestHandleClientSearchFilesErrors(t *testing.T) {
	server := httpdServer{
		enableWebClient: true,
	}
	err := server.initializeRouter()
	require.NoError(t, err)

	// the auth failure cases are served through the router so the route
	// registration and the webclient middleware chain are exercised too

	// no jwt cookie: jwtAuthenticatorWebClient redirects to the login page
	// (the webclient audience redirects instead of returning an API error);
	// getting a redirect rather than a 404 proves the route is registered
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, webClientSearchPath+"?query=x", nil)
	server.router.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Contains(t, rr.Header().Get("Location"), webClientLoginPath)

	// valid cookie with an empty username: the middlewares pass it through
	// and the handler returns 403
	c := &jwt.Claims{
		Username:    "",
		Permissions: nil,
	}
	c.SetExpiry(time.Now().Add(10 * time.Minute))
	c.Audience = []string{tokenAudienceWebClient, "192.0.2.1"} // httptest.NewRequest RemoteAddr IP
	token, err := server.tokenAuth.Sign(c)
	require.NoError(t, err)

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, webClientSearchPath+"?query=x", nil)
	req.Header.Set("Cookie", fmt.Sprintf("jwt=%s", token))
	server.router.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.Contains(t, rr.Body.String(), util.I18nErrorDirList403)

	// valid claims for an existing user but no query filters: 400. This case
	// calls the handler directly with claims injected in the context: a real
	// cookie would require the full login flow, out of scope here
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "searchtest-http",
			Password: "pwd",
			HomeDir:  filepath.Join(os.TempDir(), "searchtest-http"),
			Status:   1,
		},
	}
	user.Permissions = map[string][]string{"/": {dataprovider.PermAny}}
	err = dataprovider.AddUser(&user, "", "", "")
	require.NoError(t, err)
	defer dataprovider.DeleteUser(user.Username, "", "", "") //nolint:errcheck

	for _, query := range []string{"", "   ", strings.Repeat("a", webClientSearchMaxQueryLen+1)} {
		rr = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, webClientSearchPath+"?query="+url.QueryEscape(query), nil)
		req = req.WithContext(jwt.NewContext(req.Context(), &jwt.Claims{Username: user.Username}, nil))
		server.handleClientSearchFiles(rr, req)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
	}
}
