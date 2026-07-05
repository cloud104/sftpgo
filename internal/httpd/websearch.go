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
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/render"
	"github.com/rs/xid"

	"github.com/drakkan/sftpgo/v2/internal/common"
	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/jwt"
	"github.com/drakkan/sftpgo/v2/internal/util"
	"github.com/drakkan/sftpgo/v2/internal/vfs"
)

const (
	webClientSearchMaxResults  = 500
	webClientSearchMaxVisited  = 100000
	webClientSearchTimeout     = 15 * time.Second
	webClientSearchMaxQueryLen = 1024
)

var webClientSearchTypeRegexp = regexp.MustCompile(`type:(\w+)`)

type webClientSearchCondition func(name string) bool

func extensionSearchCondition(extension string) webClientSearchCondition {
	return func(name string) bool {
		return strings.EqualFold(path.Ext(name), "."+extension)
	}
}

func mimeSearchCondition(prefix string) webClientSearchCondition {
	return func(name string) bool {
		return strings.HasPrefix(mime.TypeByExtension(strings.ToLower(path.Ext(name))), prefix)
	}
}

type webClientSearchQuery struct {
	caseSensitive bool
	conditions    []webClientSearchCondition
	terms         []string
}

func (q *webClientSearchQuery) hasFilters() bool {
	return len(q.conditions) > 0 || len(q.terms) > 0
}

// matches reports whether an entry with the given name should be included.
// Type conditions never match directories: with a type filter active only
// files are returned, like the filebrowser UI behaves in practice.
func (q *webClientSearchQuery) matches(name string, isDir bool) bool {
	if len(q.conditions) > 0 {
		if isDir {
			return false
		}
		match := false
		for _, cond := range q.conditions {
			if cond(name) {
				match = true
				break
			}
		}
		if !match {
			return false
		}
	}
	if len(q.terms) == 0 {
		return true
	}
	cmpName := name
	if !q.caseSensitive {
		cmpName = strings.ToLower(name)
	}
	for _, term := range q.terms {
		if strings.Contains(cmpName, term) {
			return true
		}
	}
	return false
}

// parseWebClientSearchQuery parses the query for the WebClient recursive
// search. The syntax mirrors filebrowser v2.63.3 (search/conditions.go):
// type:image|audio|music|video match by mimetype prefix of the extension,
// any other type token matches the exact extension, case:sensitive toggles
// case handling, quoted values are a single term, plain terms are OR-ed
// and matched as substring of the entry name.
func parseWebClientSearchQuery(value string) *webClientSearchQuery {
	q := &webClientSearchQuery{
		caseSensitive: strings.Contains(value, "case:sensitive"),
	}
	value = strings.ReplaceAll(value, "case:insensitive", "")
	value = strings.ReplaceAll(value, "case:sensitive", "")
	value = strings.TrimSpace(value)

	for _, m := range webClientSearchTypeRegexp.FindAllStringSubmatch(value, -1) {
		if len(m) < 2 {
			continue
		}
		switch m[1] {
		case "image":
			q.conditions = append(q.conditions, mimeSearchCondition("image"))
		case "audio", "music":
			q.conditions = append(q.conditions, mimeSearchCondition("audio"))
		case "video":
			q.conditions = append(q.conditions, mimeSearchCondition("video"))
		default:
			q.conditions = append(q.conditions, extensionSearchCondition(m[1]))
		}
	}
	if len(q.conditions) > 0 {
		value = webClientSearchTypeRegexp.ReplaceAllString(value, "")
	}
	if !q.caseSensitive {
		value = strings.ToLower(value)
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return q
	}
	if value[0] == '"' && value[len(value)-1] == '"' && len(value) > 1 {
		q.terms = []string{strings.TrimSuffix(strings.TrimPrefix(value, `"`), `"`)}
		return q
	}
	q.terms = strings.Fields(value)
	return q
}

type webClientSearchResult struct {
	Path string `json:"path"`
	Dir  bool   `json:"dir"`
}

type webClientSearchResponse struct {
	Results   []webClientSearchResult `json:"results"`
	Truncated bool                    `json:"truncated"`
}

// searchUserFiles walks the virtual tree rooted at scope with an iterative
// BFS built on Connection.ReadDir, so permissions (ReadDir already enforces
// the list permission per directory) and virtual folders behave exactly like
// the regular WebClient listing. Unreadable subdirectories are silently
// pruned; only an error opening the scope itself is returned so the handler
// can map it (403/404). The walk stops early, flagging truncation, when
// maxResults is reached, when webClientSearchMaxVisited entries were
// enumerated, when the context expires or when a read error occurs in the
// middle of a listing.
func searchUserFiles(ctx context.Context, conn *Connection, scope string,
	query *webClientSearchQuery, maxResults int,
) ([]webClientSearchResult, bool, error) {
	results := make([]webClientSearchResult, 0, 32)
	visited := 0
	queue := []string{scope}
	isFirst := true

	for len(queue) > 0 {
		if ctx.Err() != nil {
			return results, true, nil
		}
		dir := queue[0]
		queue = queue[1:]
		lister, err := conn.ReadDir(dir)
		if err != nil {
			if isFirst {
				return nil, false, err
			}
			continue // silently prune unreadable subdirectories
		}
		isFirst = false
		for {
			if ctx.Err() != nil {
				lister.Close()
				return results, true, nil
			}
			entries, err := lister.Next(vfs.ListerBatchSize)
			finished := errors.Is(err, io.EOF)
			if err != nil && !finished {
				lister.Close()
				return results, true, nil
			}
			for _, info := range entries {
				visited++
				if visited > webClientSearchMaxVisited {
					lister.Close()
					return results, true, nil
				}
				virtualPath := path.Join(dir, info.Name())
				if info.IsDir() {
					queue = append(queue, virtualPath)
				}
				if query.matches(info.Name(), info.IsDir()) {
					relPath := strings.TrimPrefix(strings.TrimPrefix(virtualPath, scope), "/")
					results = append(results, webClientSearchResult{Path: relPath, Dir: info.IsDir()})
					if len(results) >= maxResults {
						lister.Close()
						return results, true, nil
					}
				}
			}
			if finished {
				break
			}
		}
		lister.Close()
	}
	return results, false, nil
}

// handleClientSearchFiles is the WebClient recursive search endpoint. The
// auth/connection boilerplate mirrors handleClientGetDirContents; the success
// response is a single JSON object {"results": [...], "truncated": bool}.
func (s *httpdServer) handleClientSearchFiles(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)
	claims, err := jwt.FromContext(r.Context())
	if err != nil || claims.Username == "" {
		sendAPIResponse(w, r, nil, util.I18nErrorDirList403, http.StatusForbidden)
		return
	}

	user, err := dataprovider.GetUserWithGroupSettings(claims.Username, "")
	if err != nil {
		sendAPIResponse(w, r, nil, util.I18nErrorDirListUser, getRespStatus(err))
		return
	}

	rawQuery := r.URL.Query().Get("query")
	if len(rawQuery) > webClientSearchMaxQueryLen {
		sendAPIResponse(w, r, nil, "search query is too long", http.StatusBadRequest)
		return
	}
	query := parseWebClientSearchQuery(rawQuery)
	if !query.hasFilters() {
		sendAPIResponse(w, r, nil, "search query is required", http.StatusBadRequest)
		return
	}

	connID := xid.New().String()
	protocol := getProtocolFromRequest(r)
	connectionID := fmt.Sprintf("%s_%s", protocol, connID)
	if err := checkHTTPClientUser(&user, r, connectionID, false, false); err != nil {
		sendAPIResponse(w, r, err, getI18NErrorString(err, util.I18nErrorDirList403), http.StatusForbidden)
		return
	}
	baseConn := common.NewBaseConnection(connID, protocol, util.GetHTTPLocalAddress(r), r.RemoteAddr, user)
	connection := newConnection(baseConn, w, r)
	if err = common.Connections.Add(connection); err != nil {
		sendAPIResponse(w, r, err, util.I18nErrorDirList429, http.StatusTooManyRequests)
		return
	}
	defer common.Connections.Remove(connection.GetID())

	scope := connection.User.GetCleanedPath(r.URL.Query().Get("path"))
	ctx, cancel := context.WithTimeout(r.Context(), webClientSearchTimeout)
	defer cancel()
	results, truncated, err := searchUserFiles(ctx, connection, scope, query, webClientSearchMaxResults)
	if err != nil {
		statusCode := getMappedStatusCode(err)
		sendAPIResponse(w, r, err, i18nListDirMsg(statusCode), statusCode)
		return
	}
	render.JSON(w, r, webClientSearchResponse{Results: results, Truncated: truncated})
}
