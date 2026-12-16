export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const KV_KEY = "embe_master_json";

    // =========================================================================
    // 0. MỞ QUYỀN TẢI CÔNG KHAI ICON & MANIFEST CHO MÀN HÌNH CHÍNH IPHONE/ANDROID
    // =========================================================================
    const PUBLIC_ICON_PATHS = [
      "/apple-touch-icon.png",
      "/apple-touch-icon-precomposed.png",
      "/favicon.ico",
      "/favicon.png",
      "/manifest.json",
    ];
    if (request.method === "GET" && PUBLIC_ICON_PATHS.includes(url.pathname)) {
      return env.ASSETS.fetch(request);
    }

    // =========================================================================
    // 1. API ĐỒNG BỘ TỪ APPLE SHORTCUTS (XÁC THỰC BẰNG HEADER X-Sync-Token)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/sync-embe") {
      const configuredSyncToken = String(env.SYNC_TOKEN || "").trim();
      const incomingToken = String(request.headers.get("X-Sync-Token") || "").trim();

      if (!configuredSyncToken) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: "Chưa cấu hình biến bí mật SYNC_TOKEN trên Cloudflare Dashboard.",
          }),
          {
            status: 500,
            headers: { "Content-Type": "application/json; charset=UTF-8" },
          }
        );
      }

      if (!incomingToken || incomingToken !== configuredSyncToken) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: "Sai mã xác thực X-Sync-Token.",
          }),
          {
            status: 401,
            headers: { "Content-Type": "application/json; charset=UTF-8" },
          }
        );
      }

      if (!env.LUCA_KV) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: "Chưa gắn KV Namespace (binding: LUCA_KV) trong wrangler.jsonc.",
          }),
          {
            status: 500,
            headers: { "Content-Type": "application/json; charset=UTF-8" },
          }
        );
      }

      try {
        const rawBody = await request.text();
        const parsed = JSON.parse(rawBody);

        // Hỗ trợ cả file JSON gốc từ app embé lẫn dạng bọc trong { data: ... }
        const rawData = Array.isArray(parsed?.activities) ? parsed : parsed?.data;

        if (!rawData || !Array.isArray(rawData.activities)) {
          return new Response(
            JSON.stringify({
              ok: false,
              error: "Tệp JSON không đúng định dạng xuất từ ứng dụng embé.",
            }),
            {
              status: 400,
              headers: { "Content-Type": "application/json; charset=UTF-8" },
            }
          );
        }

        // Tạo tên tệp hiển thị gọn gàng theo ngày xuất dữ liệu
        const headerFileName = request.headers.get("X-File-Name");
        const dateTag = (rawData.exportedAt || new Date().toISOString()).slice(0, 10);
        const fileName = headerFileName
          ? String(headerFileName).slice(0, 120)
          : `embe-shortcuts-${dateTag}.json`;

        const recordToSave = {
          uploadedAt: new Date().toISOString(),
          fileName,
          data: rawData,
        };

        await env.LUCA_KV.put(KV_KEY, JSON.stringify(recordToSave));

        return new Response(
          JSON.stringify({
            ok: true,
            message: "Đã đồng bộ dữ liệu bé Luca lên Cloudflare KV!",
            fileName: recordToSave.fileName,
            uploadedAt: recordToSave.uploadedAt,
            activitiesCount: rawData.activities.length,
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json; charset=UTF-8" },
          }
        );
      } catch (err) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: "Lỗi đọc hoặc lưu dữ liệu JSON: " + (err?.message || "Unknown"),
          }),
          {
            status: 400,
            headers: { "Content-Type": "application/json; charset=UTF-8" },
          }
        );
      }
    }

    // =========================================================================
    // 2. KIỂM TRA CẤU HÌNH MẬT KHẨU GIA ĐÌNH (FAMILY_PASS)
    // =========================================================================
    const rawPass = env.FAMILY_PASS;
    if (!rawPass || String(rawPass).trim() === "") {
      return new Response(
        "Lỗi cấu hình: Worker chưa nhận được biến FAMILY_PASS trên Cloudflare Dashboard.",
        {
          status: 500,
          headers: { "Content-Type": "text/plain; charset=UTF-8" },
        }
      );
    }

    const PASS = String(rawPass).trim();
    const SECRET = env.COOKIE_SECRET || `luca-family-secret-${PASS}`;
    const COOKIE_NAME = "luca_family_auth";

    // Hàm ký token cookie bằng HMAC-SHA256 chống giả mạo
    async function signToken(value) {
      const enc = new TextEncoder();
      const key = await crypto.subtle.importKey(
        "raw",
        enc.encode(SECRET),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
      const sig = await crypto.subtle.sign("HMAC", key, enc.encode(value));
      return Array.from(new Uint8Array(sig))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }

    const expectedToken = await signToken("authorized_luca_family");

    // Đọc cookie xác thực hiện tại
    const cookieHeader = request.headers.get("Cookie") || "";
    const cookies = Object.fromEntries(
      cookieHeader.split(";").map((c) => {
        const idx = c.indexOf("=");
        return idx === -1
          ? [c.trim(), ""]
          : [c.slice(0, idx).trim(), c.slice(idx + 1).trim()];
      })
    );

    const isAuthenticated = cookies[COOKIE_NAME] === expectedToken;

    // 3. Đăng xuất nếu truy cập /logout
    if (url.pathname === "/logout") {
      return new Response(null, {
        status: 302,
        headers: {
          Location: "/",
          "Set-Cookie": `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
        },
      });
    }

    // 4. Xử lý đăng nhập từ form web (POST /__luca_login)
    if (request.method === "POST" && url.pathname === "/__luca_login") {
      try {
        const formData = await request.formData();
        const inputPass = (formData.get("password") || "").toString().trim();
        const redirectTo = (formData.get("redirect") || "/").toString();
        const safeRedirect = redirectTo.startsWith("/") ? redirectTo : "/";

        if (inputPass === PASS) {
          return new Response(null, {
            status: 302,
            headers: {
              Location: safeRedirect,
              "Set-Cookie": `${COOKIE_NAME}=${expectedToken}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=7776000`,
            },
          });
        }
      } catch (e) {
        // Bỏ qua lỗi đọc form và báo sai mật khẩu
      }

      const backPath = encodeURIComponent(url.searchParams.get("redirect") || "/");
      return new Response(null, {
        status: 302,
        headers: {
          Location: `/?error=1&redirect=${backPath}`,
        },
      });
    }

    // 5. Chặn truy cập nếu trình duyệt chưa đăng nhập
    if (!isAuthenticated) {
      if (url.pathname.startsWith("/api/")) {
        return new Response(JSON.stringify({ error: "Chưa đăng nhập" }), {
          status: 401,
          headers: { "Content-Type": "application/json; charset=UTF-8" },
        });
      }

      const hasError = url.searchParams.get("error") === "1";
      const targetPath =
        url.pathname === "/" && url.searchParams.get("redirect")
          ? url.searchParams.get("redirect")
          : url.pathname + url.search;

      return new Response(renderLoginPage({ hasError, targetPath }), {
        status: 401,
        headers: {
          "Content-Type": "text/html; charset=UTF-8",
          "Cache-Control": "no-store, no-cache, must-revalidate",
        },
      });
    }

    // =========================================================================
    // 6. API ĐỒNG BỘ DỮ LIỆU EMBÉ QUA TRÌNH DUYỆT WEB (ĐÃ XÁC THỰC COOKIE)
    // =========================================================================

    // GET /api/embe-data -> Lấy dữ liệu mới nhất từ KV (hoặc fallback từ GitHub)
    if (request.method === "GET" && url.pathname === "/api/embe-data") {
      if (env.LUCA_KV) {
        try {
          const kvRecord = await env.LUCA_KV.get(KV_KEY, "json");
          if (kvRecord && kvRecord.data) {
            return new Response(
              JSON.stringify({
                source: "kv",
                fileName: kvRecord.fileName || "embe.json",
                uploadedAt: kvRecord.uploadedAt || null,
                data: kvRecord.data,
              }),
              {
                status: 200,
                headers: {
                  "Content-Type": "application/json; charset=UTF-8",
                  "Cache-Control": "no-store",
                },
              }
            );
          }
        } catch (e) {
          // Nếu lỗi đọc KV, thử fallback sang file tĩnh trên GitHub
        }
      }

      // Fallback sang file tĩnh public/data/embe.json nếu KV chưa có dữ liệu
      try {
        const assetRes = await env.ASSETS.fetch(
          new Request(new URL("/data/embe.json", request.url))
        );
        if (assetRes.ok) {
          const assetData = await assetRes.json();
          return new Response(
            JSON.stringify({
              source: "github",
              fileName: "embe.json",
              uploadedAt: null,
              data: assetData,
            }),
            {
              status: 200,
              headers: {
                "Content-Type": "application/json; charset=UTF-8",
                "Cache-Control": "no-store",
              },
            }
          );
        }
      } catch (e) {}

      return new Response(
        JSON.stringify({ error: "Chưa có dữ liệu nhật ký nào được lưu." }),
        {
          status: 404,
          headers: { "Content-Type": "application/json; charset=UTF-8" },
        }
      );
    }

    // POST /api/embe-data -> Ghi đè file embé mới từ nút upload trên web
    if (request.method === "POST" && url.pathname === "/api/embe-data") {
      if (!env.LUCA_KV) {
        return new Response(
          JSON.stringify({
            error:
              "Chưa gắn KV Namespace (binding: LUCA_KV) trong wrangler.jsonc hoặc Cloudflare Dashboard.",
          }),
          {
            status: 500,
            headers: { "Content-Type": "application/json; charset=UTF-8" },
          }
        );
      }

      try {
        const body = await request.json();
        const rawData = body?.data;
        const fileName = String(body?.fileName || "embe.json").slice(0, 120);

        if (!rawData || !Array.isArray(rawData.activities)) {
          return new Response(
            JSON.stringify({
              error: "Tệp JSON không đúng cấu trúc xuất từ ứng dụng embé.",
            }),
            {
              status: 400,
              headers: { "Content-Type": "application/json; charset=UTF-8" },
            }
          );
        }

        const recordToSave = {
          uploadedAt: new Date().toISOString(),
          fileName,
          data: rawData,
        };

        await env.LUCA_KV.put(KV_KEY, JSON.stringify(recordToSave));

        return new Response(
          JSON.stringify({
            ok: true,
            uploadedAt: recordToSave.uploadedAt,
            fileName: recordToSave.fileName,
            count: rawData.activities.length,
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json; charset=UTF-8" },
          }
        );
      } catch (err) {
        return new Response(
          JSON.stringify({
            error: "Lỗi lưu dữ liệu lên Cloudflare KV: " + (err?.message || "Unknown"),
          }),
          {
            status: 500,
            headers: { "Content-Type": "application/json; charset=UTF-8" },
          }
        );
      }
    }

    // 7. Tự động trả dữ liệu KV mới nhất khi Trang chủ gọi ./data/embe.json
    if (request.method === "GET" && url.pathname === "/data/embe.json" && env.LUCA_KV) {
      try {
        const kvRecord = await env.LUCA_KV.get(KV_KEY, "json");
        if (kvRecord && kvRecord.data) {
          return new Response(JSON.stringify(kvRecord.data), {
            status: 200,
            headers: {
              "Content-Type": "application/json; charset=UTF-8",
              "Cache-Control": "no-store",
            },
          });
        }
      } catch (e) {}
    }

    // 8. Trả về các file tĩnh bình thường trong public/
    return env.ASSETS.fetch(request);
  },
};

function renderLoginPage({ hasError, targetPath }) {
  const safeTarget = targetPath.replace(/"/g, "&quot;");
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Đăng Nhập — Thư Viện Gia Đình Bé Luca</title>
  <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
  <link rel="icon" type="image/png" href="/apple-touch-icon.png" />
  <meta name="apple-mobile-web-app-title" content="Bé Luca" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@700;800&display=swap" rel="stylesheet" />
  <style>
    :root {
      --cream-50: #FDFBF7;
      --cream-100: #F8F4EC;
      --cream-200: #EFE6D5;
      --sage-50: #F2F7F4;
      --sage-100: #E0ECE5;
      --sage-500: #4E8068;
      --sage-600: #3D6653;
      --sage-700: #2E4E40;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      background: radial-gradient(circle at top, var(--sage-50) 0%, var(--cream-50) 65%);
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
      color: #1E293B;
      -webkit-font-smoothing: antialiased;
    }
    .card {
      width: 100%;
      max-width: 420px;
      background: #FFFFFF;
      border: 1px solid var(--cream-200);
      border-radius: 28px;
      padding: 32px 28px;
      box-shadow: 0 18px 40px -12px rgba(61, 102, 83, 0.14);
    }
    .logo-wrap {
      width: 64px;
      height: 64px;
      border-radius: 22px;
      background: var(--sage-600);
      color: #FFFFFF;
      display: flex;
      align-items: center;
      justify-content: center;
      margin: 0 auto 18px;
      box-shadow: 0 10px 20px -6px rgba(61, 102, 83, 0.35);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--sage-700);
      background: var(--sage-100);
      padding: 4px 12px;
      border-radius: 999px;
      margin-bottom: 10px;
    }
    .header { text-align: center; margin-bottom: 24px; }
    h1 {
      font-family: 'Plus Jakarta Sans', sans-serif;
      font-size: 24px;
      font-weight: 800;
      color: #1E293B;
      letter-spacing: -0.02em;
    }
    .subtitle { font-size: 14px; color: #64748B; margin-top: 6px; line-height: 1.5; }
    .error-box {
      background: #FEF2F2;
      border: 1px solid #FECACA;
      color: #B91C1C;
      font-size: 13px;
      font-weight: 500;
      padding: 11px 14px;
      border-radius: 14px;
      margin-bottom: 16px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    label { display: block; font-size: 13px; font-weight: 600; color: #334155; margin-bottom: 8px; }
    .input-group { position: relative; margin-bottom: 18px; }
    input[type="password"],
    input[type="text"] {
      width: 100%;
      padding: 13px 46px 13px 16px;
      font-size: 15px;
      font-family: inherit;
      color: #1E293B;
      background: var(--cream-50);
      border: 1.5px solid var(--cream-200);
      border-radius: 16px;
      outline: none;
      transition: border-color 0.2s, box-shadow 0.2s, background-color 0.2s;
    }
    input:focus {
      background: #FFFFFF;
      border-color: var(--sage-500);
      box-shadow: 0 0 0 4px rgba(78, 128, 104, 0.14);
    }
    .toggle-btn {
      position: absolute;
      right: 12px;
      top: 50%;
      transform: translateY(-50%);
      background: none;
      border: none;
      color: #64748B;
      cursor: pointer;
      padding: 6px;
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .toggle-btn:hover { color: var(--sage-700); background: var(--cream-100); }
    .submit-btn {
      width: 100%;
      padding: 14px 20px;
      font-family: 'Plus Jakarta Sans', sans-serif;
      font-size: 15px;
      font-weight: 700;
      color: #FFFFFF;
      background: var(--sage-600);
      border: none;
      border-radius: 16px;
      cursor: pointer;
      box-shadow: 0 8px 18px -4px rgba(61, 102, 83, 0.32);
      transition: background-color 0.2s, transform 0.15s;
    }
    .submit-btn:hover { background: var(--sage-700); }
    .submit-btn:active { transform: scale(0.99); }
    .footer-note {
      margin-top: 20px;
      padding-top: 16px;
      border-top: 1px solid var(--cream-100);
      text-align: center;
      font-size: 12px;
      color: #94A3B8;
      line-height: 1.5;
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="header">
      <div class="logo-wrap" aria-hidden="true">
        <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <rect width="18" height="11" x="3" y="11" rx="2" ry="2"></rect>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        </svg>
      </div>
      <div class="badge">🔒 Khu vực nội bộ gia đình</div>
      <h1>Thư Viện Của Bé Luca</h1>
      <p class="subtitle">Nhập mật khẩu gia đình để xem cẩm nang chăm sóc và hướng dẫn sử dụng.</p>
    </div>

    ${
      hasError
        ? `<div class="error-box" role="alert">
            <span>⚠️</span>
            <span>Mật khẩu chưa đúng, bạn vui lòng thử lại nhé!</span>
          </div>`
        : ""
    }

    <form method="POST" action="/__luca_login?redirect=${encodeURIComponent(targetPath)}">
      <input type="hidden" name="redirect" value="${safeTarget}" />
      <label for="passwordInput">Mật khẩu truy cập</label>
      <div class="input-group">
        <input
          type="password"
          id="passwordInput"
          name="password"
          placeholder="Nhập mật khẩu..."
          autocomplete="current-password"
          required
          autofocus
        />
        <button type="button" class="toggle-btn" id="togglePass" aria-label="Hiện hoặc ẩn mật khẩu">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"></path>
            <circle cx="12" cy="12" r="3"></circle>
          </svg>
        </button>
      </div>

      <button type="submit" class="submit-btn">Mở Thư Viện</button>
    </form>

    <p class="footer-note">
      Trình duyệt sẽ tự động ghi nhớ đăng nhập trong 90 ngày cho các lần truy cập sau.
    </p>
  </main>

  <script>
    const passInput = document.getElementById('passwordInput');
    const toggleBtn = document.getElementById('togglePass');
    toggleBtn.addEventListener('click', () => {
      passInput.type = passInput.type === 'password' ? 'text' : 'password';
    });
  </script>
</body>
</html>`;
}
