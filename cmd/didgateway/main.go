// didgateway exposes a lightweight HTTP/CORS gateway in front of a local
// 9mint (Tendermint v0.34) RPC endpoint for settling and resolving
// did:9mint hybrid post-quantum W3C DID documents.
//
//	GET  /9mint/status      -> chain id, height, app hash, peer count
//	GET  /did/9mint         -> committed did:9mint list + height
//	GET  /did/9mint/<id>    -> application/did+json document (or 404)
//	POST /did/9mint         -> broadcast signed v2 did_put/did_rotate/did_revoke tx
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type gateway struct {
	rpcURL string
	client *http.Client
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8090", "HTTP listen address")
	rpc := flag.String("rpc", "http://127.0.0.1:26657", "9mint Tendermint RPC URL")
	flag.Parse()

	gw := &gateway{
		rpcURL: strings.TrimRight(*rpc, "/"),
		client: &http.Client{Timeout: 15 * time.Second},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/9mint/status", gw.handleStatus)
	mux.HandleFunc("/did/9mint", gw.handleDIDRoot)
	mux.HandleFunc("/did/9mint/", gw.handleDIDByID)

	log.Printf("didgateway listening on %s -> 9mint RPC %s", *listen, gw.rpcURL)
	srv := &http.Server{
		Addr:              *listen,
		Handler:           withCORS(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Expose-Headers", "X-9mint-Height")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (g *gateway) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}

	var statusResp struct {
		Result struct {
			NodeInfo struct {
				ID      string `json:"id"`
				Network string `json:"network"`
				Moniker string `json:"moniker"`
			} `json:"node_info"`
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
				LatestAppHash     string `json:"latest_app_hash"`
				LatestBlockTime   string `json:"latest_block_time"`
				CatchingUp        bool   `json:"catching_up"`
			} `json:"sync_info"`
			ValidatorInfo struct {
				VotingPower string `json:"voting_power"`
			} `json:"validator_info"`
		} `json:"result"`
	}
	if err := g.getJSON("/status", &statusResp); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}

	var netResp struct {
		Result struct {
			NPeers string `json:"n_peers"`
		} `json:"result"`
	}
	_ = g.getJSON("/net_info", &netResp)

	var valResp struct {
		Result struct {
			Total string `json:"total"`
		} `json:"result"`
	}
	_ = g.getJSON("/validators", &valResp)

	writeJSON(w, http.StatusOK, map[string]any{
		"chainId":     statusResp.Result.NodeInfo.Network,
		"moniker":     statusResp.Result.NodeInfo.Moniker,
		"nodeId":      statusResp.Result.NodeInfo.ID,
		"height":      statusResp.Result.SyncInfo.LatestBlockHeight,
		"appHash":     statusResp.Result.SyncInfo.LatestAppHash,
		"blockTime":   statusResp.Result.SyncInfo.LatestBlockTime,
		"catchingUp":  statusResp.Result.SyncInfo.CatchingUp,
		"votingPower": statusResp.Result.ValidatorInfo.VotingPower,
		"peers":       netResp.Result.NPeers,
		"validators":  valResp.Result.Total,
	})
}

func (g *gateway) handleDIDRoot(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		val, height, code, msg, err := g.abciQuery("/dids")
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		if code != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": msg, "code": code})
			return
		}
		var dids []string
		_ = json.Unmarshal(val, &dids)
		if dids == nil {
			dids = []string{}
		}
		w.Header().Set("X-9mint-Height", height)
		writeJSON(w, http.StatusOK, map[string]any{
			"height": height,
			"dids":   dids,
		})

	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read body: " + err.Error()})
			return
		}
		body = bytes.TrimSpace(body)
		if len(body) == 0 || !json.Valid(body) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "body must be valid JSON transaction"})
			return
		}

		var envelope struct {
			Op  string `json:"op"`
			DID string `json:"did"`
		}
		_ = json.Unmarshal(body, &envelope)
		if envelope.Op != "did_put" && envelope.Op != "did_rotate" && envelope.Op != "did_revoke" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "only did_put, did_rotate, and did_revoke are accepted"})
			return
		}

		rpcReq := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "broadcast_tx_commit",
			"params": map[string]any{
				"tx": base64.StdEncoding.EncodeToString(body),
			},
		}
		reqBytes, _ := json.Marshal(rpcReq)
		resp, err := g.client.Post(g.rpcURL, "application/json", bytes.NewReader(reqBytes))
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		defer resp.Body.Close()

		var rpcResp struct {
			Result struct {
				CheckTx struct {
					Code uint32 `json:"code"`
					Log  string `json:"log"`
				} `json:"check_tx"`
				DeliverTx struct {
					Code uint32 `json:"code"`
					Log  string `json:"log"`
				} `json:"deliver_tx"`
				Hash   string `json:"hash"`
				Height string `json:"height"`
			} `json:"result"`
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
				Data    string `json:"data"`
			} `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "decode rpc: " + err.Error()})
			return
		}
		if rpcResp.Error != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("%s: %s", rpcResp.Error.Message, rpcResp.Error.Data),
			})
			return
		}
		if rpcResp.Result.CheckTx.Code != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"stage": "check_tx",
				"code":  rpcResp.Result.CheckTx.Code,
				"error": rpcResp.Result.CheckTx.Log,
			})
			return
		}
		if rpcResp.Result.DeliverTx.Code != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"stage": "deliver_tx",
				"code":  rpcResp.Result.DeliverTx.Code,
				"error": rpcResp.Result.DeliverTx.Log,
			})
			return
		}

		w.Header().Set("X-9mint-Height", rpcResp.Result.Height)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"did":    envelope.DID,
			"op":     envelope.Op,
			"height": rpcResp.Result.Height,
			"hash":   rpcResp.Result.Hash,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (g *gateway) handleDIDByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/did/9mint/"), "/")
	if id == "" {
		g.handleDIDRoot(w, r)
		return
	}

	val, height, code, msg, err := g.abciQuery("/did/" + id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	if code != 0 || len(val) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": msg, "height": height})
		return
	}
	w.Header().Set("Content-Type", "application/did+json")
	w.Header().Set("X-9mint-Height", height)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(val)
}

func (g *gateway) abciQuery(path string) (value []byte, height string, code uint32, logMsg string, err error) {
	q := fmt.Sprintf("/abci_query?path=%s", url.QueryEscape(`"`+path+`"`))
	var resp struct {
		Result struct {
			Response struct {
				Code   uint32 `json:"code"`
				Log    string `json:"log"`
				Value  string `json:"value"`
				Height string `json:"height"`
			} `json:"response"`
		} `json:"result"`
	}
	if err := g.getJSON(q, &resp); err != nil {
		return nil, "", 0, "", err
	}
	r := resp.Result.Response
	var raw []byte
	if r.Value != "" {
		raw, err = base64.StdEncoding.DecodeString(r.Value)
		if err != nil {
			return nil, r.Height, r.Code, r.Log, err
		}
	}
	return raw, r.Height, r.Code, r.Log, nil
}

func (g *gateway) getJSON(path string, dst any) error {
	resp, err := g.client.Get(g.rpcURL + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
