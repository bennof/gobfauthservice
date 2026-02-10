package main

/*
Example handlers for quick testing.

Summary
-------
- HelloHTML: returns a simple HTML page.
- HelloJSON: returns a simple JSON response for API testing.
*/

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/bennof/gobfwebservice/middleware"
	auth_middleware "github.com/bennof/gobfauthservice/middleware"
)

// HelloHTML writes a minimal HTML response.
func HelloHTML(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	_, _ = w.Write([]byte(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Hello</title></head>
<body>
  <h1>Hello (HTML)</h1>
  <p>This is a test handler.</p>
	<div id="HashParams"></div>
	<div id="Log"></div>

<div id="AuthActions">
	<button id="btnUse">Use</button>
	<button id="btnVerify">Verify</button>
	<button id="btnRefresh">Refresh</button>
</div>
	

	<script>

function getHashParams() {
	const hash = window.location.hash;
	if (!hash || hash.length < 2) return {};

	return Object.fromEntries(
		hash
			.substring(1)
			.split("&")
			.map(p => p.split("=").map(decodeURIComponent))
	);
}

const params = getHashParams();
const target = document.getElementById("HashParams");
const out = document.getElementById("Log");

for (const [key, value] of Object.entries(params)) {
		const div = document.createElement("div");
		div.textContent = key+": "+value;
		target.appendChild(div);
}

function log(title, data) {

		const pre = document.createElement("pre");
		pre.textContent = title + ":\n" + JSON.stringify(data, null, 2);
		out.appendChild(pre);
	}

	async function post(url, body) {
		const res = await fetch(url, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify(body),
		});
		const text = await res.text();
		try {
			return { status: res.status, body: JSON.parse(text) };
		} catch {
			return { status: res.status, body: text };
		}
	}

	document.getElementById("btnUse").onclick = async () => {
		const params = getHashParams();
	if (!params.access_token) {
		log("Use", { error: "no access_token in URL hash" });
		return;
	}

	const res = await fetch("/api/", {
		method: "GET",
		headers: {
			"Authorization": "Bearer " + params.access_token
		}
	});

	const text = await res.text();
	let body;
	try {
		body = JSON.parse(text);
	} catch {
		body = text;
	}

	log("Use (Bearer /api/)", {
		status: res.status,
		body: body
	});
	};

document.getElementById("btnVerify").onclick = async () => {
		const p = getHashParams();
		const r = await post("/auth/verify", { token: params.access_token });
		log("Verify", r);
	};

	document.getElementById("btnRefresh").onclick = async () => {
		const r = await post("/auth/refresh", { refresh_token: params.refresh_token });
		if (r.body?.access_token) {
			location.hash =
				"access_token=" + r.body.access_token +
				"&refresh_token=" + r.body.refresh_token;
		}
		log("Refresh", r);
	};

</script>
</body>
</html>`))
}

// HelloJSON writes a minimal JSON response.
func HelloJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	claims, _ := auth_middleware.GetJWTClaims(r.Context())

	resp := map[string]any{
		"ok":         true,
		"message":    "Hello (JSON)",
		"path":       r.URL.RequestURI(),
		"method":     r.Method,
		"timestamp":  time.Now().UTC().Format(time.RFC3339),
		"request_id": middleware.GetRequestID(r.Context()),
	}

	// Optional JWT information (only present if JWTAuth middleware ran)
	if claims != nil {
		resp["auth"] = map[string]any{
			"user_id": claims.UserID,
			"role":    claims.Role,
			"issuer":  claims.Issuer,
			"expires": claims.ExpiresAt.Time.UTC().Format(time.RFC3339),
		}
	}

	_ = json.NewEncoder(w).Encode(resp)
}
