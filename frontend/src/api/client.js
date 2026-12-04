let csrfToken = "";
let unauthorizedHandler = null;

export function setCsrfToken(token) {
  if (token) csrfToken = token;
}

export function getCsrfToken() {
  return csrfToken;
}

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

export async function apiRequest(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});

  if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }

  let body = options.body;
  let serializedBody = body;
  if (body && !(body instanceof FormData) && typeof body === "object") {
    headers.set("Content-Type", "application/json");
    serializedBody = JSON.stringify(body);
  }

  const resp = await fetch(path, {
    ...options,
    method,
    headers,
    body: serializedBody,
    credentials: "include",
  });

  if (options.rawResponse) {
    return resp;
  }

  const contentType = resp.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await resp.json() : null;

  if (!resp.ok) {
    if (
      resp.status === 400 &&
      !options._csrfRetried &&
      (path === "/api/v1/auth/login" || path === "/api/v1/auth/register") &&
      String(data?.detail || "").includes("CSRF")
    ) {
      const meResp = await fetch("/api/v1/auth/me", { credentials: "include" });
      if (meResp.ok) {
        const meData = await meResp.json();
        if (meData?.csrf_token) {
          setCsrfToken(meData.csrf_token);
          return apiRequest(path, { ...options, _csrfRetried: true });
        }
      }
    }
    if (resp.status === 401 && path !== "/api/v1/auth/login" && unauthorizedHandler) {
      unauthorizedHandler();
    }
    const message = (data && (data.error || data.detail)) || `Request failed (${resp.status})`;
    const err = new Error(message);
    err.status = resp.status;
    err.data = data;
    throw err;
  }

  if (data && data.csrf_token) {
    setCsrfToken(data.csrf_token);
  }
  return data;
}
