export default {
  async fetch(request, env, ctx) {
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
    // 1.5. WEBHOOK TELEGRAM HỎI ĐÁP 2 CHIỀU (/api/telegram-webhook)
    // =========================================================================
    if (
      request.method === "POST" &&
      url.pathname.replace(/\/+$/, "") === "/api/telegram-webhook"
    ) {
      const configuredToken = String(env.TELEGRAM_BOT_TOKEN || "").trim();
      if (!configuredToken) {
        return new Response("OK", { status: 200 });
      }

      const expectedSecret = await deriveTelegramWebhookSecret(env);
      const incomingSecret = String(
        request.headers.get("X-Telegram-Bot-Api-Secret-Token") || ""
      ).trim();

      if (!incomingSecret || incomingSecret !== expectedSecret) {
        await saveTelegramWebhookDebug(env, {
          status: "secret_mismatch",
          hasIncomingSecret: Boolean(incomingSecret),
          path: url.pathname,
          origin: url.origin,
        });
        return new Response("Forbidden", { status: 403 });
      }

      try {
        const update = await request.json();
        const work = handleTelegramWebhookUpdate(env, update).catch(async (err) => {
          console.error("Telegram webhook error:", err);
          await saveTelegramWebhookDebug(env, {
            status: "unhandled_error",
            error: err?.message || String(err),
          });
        });
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(work);
        } else {
          await work;
        }
      } catch (e) {
        await saveTelegramWebhookDebug(env, {
          status: "invalid_json",
          error: e?.message || "Invalid JSON body",
        });
      }

      return new Response("OK", { status: 200 });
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

    // =========================================================================
    // 8. API PHÂN TÍCH DỮ LIỆU CHUYÊN SÂU BẰNG GEMINI AI (/api/analyze-luca)
    // =========================================================================
    if (url.pathname === "/api/analyze-luca") {
      const AI_CACHE_KEY = "embe_ai_analysis_cache";

      // Lấy dữ liệu mới nhất của Luca từ KV hoặc fallback từ GitHub
      let kvRecord = null;
      if (env.LUCA_KV) {
        try {
          kvRecord = await env.LUCA_KV.get(KV_KEY, "json");
        } catch (e) {}
      }

      let rawData = kvRecord?.data || null;
      if (!rawData) {
        try {
          const assetRes = await env.ASSETS.fetch(
            new Request(new URL("/data/embe.json", request.url))
          );
          if (assetRes.ok) rawData = await assetRes.json();
        } catch (e) {}
      }

      if (!rawData || !Array.isArray(rawData.activities)) {
        return new Response(
          JSON.stringify({ ok: false, error: "Chưa có dữ liệu nhật ký của Luca để phân tích." }),
          { status: 404, headers: { "Content-Type": "application/json; charset=UTF-8" } }
        );
      }

      const dataVersion = String(kvRecord?.uploadedAt || rawData.exportedAt || "v1");

      // GET: Kiểm tra xem đã có bản phân tích lưu sẵn trong KV cho dữ liệu hiện tại chưa
      if (request.method === "GET") {
        if (env.LUCA_KV) {
          try {
            const cached = await env.LUCA_KV.get(AI_CACHE_KEY, "json");
            if (cached && cached.dataVersion === dataVersion && cached.analysis) {
              return new Response(
                JSON.stringify({
                  ok: true,
                  cached: true,
                  analysis: cached.analysis,
                  generatedAt: cached.generatedAt,
                  model: cached.model || "gemini-3.5-flash-lite",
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
        }

        return new Response(
          JSON.stringify({
            ok: true,
            cached: false,
            hasApiKey: Boolean(env.GEMINI_API_KEY && String(env.GEMINI_API_KEY).trim()),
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

      // POST: Chạy phân tích mới hoặc trả lời câu hỏi tùy chọn của Ba/Mẹ
      if (request.method === "POST") {
        const apiKey = String(env.GEMINI_API_KEY || "").trim();
        if (!apiKey) {
          return new Response(
            JSON.stringify({
              ok: false,
              error:
                "Chưa cấu hình biến bí mật GEMINI_API_KEY trên Cloudflare Dashboard (Settings → Variables and Secrets).",
            }),
            { status: 500, headers: { "Content-Type": "application/json; charset=UTF-8" } }
          );
        }

        let body = {};
        try {
          body = await request.json();
        } catch (e) {}

        const customQuestion = String(body?.question || "").trim().slice(0, 500);
        const forceRefresh = Boolean(body?.forceRefresh);

        // Nếu là báo cáo tổng quan và không ép làm mới -> ưu tiên trả từ cache KV
        if (!customQuestion && !forceRefresh && env.LUCA_KV) {
          try {
            const cached = await env.LUCA_KV.get(AI_CACHE_KEY, "json");
            if (cached && cached.dataVersion === dataVersion && cached.analysis) {
              return new Response(
                JSON.stringify({
                  ok: true,
                  cached: true,
                  analysis: cached.analysis,
                  generatedAt: cached.generatedAt,
                  model: cached.model || "gemini-2.5-flash",
                }),
                { status: 200, headers: { "Content-Type": "application/json; charset=UTF-8" } }
              );
            }
          } catch (e) {}
        }

        try {
          const summaryPayload = buildLucaSummaryForAI(rawData);
          const systemInstruction =
            "Bạn là Trợ lý Chăm sóc Nhi khoa & Dinh dưỡng Sơ sinh đồng hành cùng gia đình bé Luca (sinh ngày 24/11/2026). " +
            "Hãy phân tích dữ liệu theo dõi thực tế từ ứng dụng embé bằng tiếng Việt ấm áp, rõ ràng, dễ hiểu cho cả bố mẹ và ông bà. " +
            "Luôn đối chiếu với số ngày tuổi, tuần tuổi và cân nặng thực tế của bé. " +
            "Trình bày mạch lạc bằng các tiêu đề ngắn (###), gạch đầu dòng (-) và in đậm (**...**) các con số quan trọng. " +
            "Không chẩn đoán bệnh thay bác sĩ; nếu thấy dấu hiệu bất thường cần đi khám, hãy nhắc nhẹ nhàng.";

          const userPrompt = customQuestion
            ? `Dựa trên dữ liệu nhật ký thực tế dưới đây của bé Luca, hãy trả lời ngắn gọn, thực tế câu hỏi sau của gia đình:\n\n**Câu hỏi:** ${customQuestion}\n\n**Dữ liệu tổng hợp của Luca (JSON):**\n${JSON.stringify(summaryPayload)}`
            : `Hãy phân tích chuyên sâu dữ liệu theo dõi gần đây của bé Luca theo 4 mục rõ ràng:\n` +
              `1. **Đánh giá lượng sữa & nhịp bú** (so với cân nặng và tuần tuổi hiện tại, tỷ lệ sữa mẹ/công thức, khoảng cách giữa các cữ).\n` +
              `2. **Đánh giá giấc ngủ & nhịp ngày/đêm** (tổng giờ ngủ, tỷ lệ ngủ ban ngày 06:00–19:00 so với ban đêm 19:00–06:00, độ dài các giấc).\n` +
              `3. **Tiêu hóa & chăm sóc hằng ngày** (số lần thay tã ướt/bẩn, vitamin, các ghi chú đặc biệt).\n` +
              `4. **Gợi ý điều chỉnh thực tế cho 2–3 ngày tới** (ngắn gọn, dễ áp dụng).\n\n` +
              `**Dữ liệu tổng hợp của Luca (JSON):**\n${JSON.stringify(summaryPayload)}`;

          const modelName = String(env.GEMINI_MODEL || "gemini-3.5-flash-lite").trim();
          const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent?key=${encodeURIComponent(apiKey)}`;

          const geminiRes = await fetch(geminiUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              systemInstruction: {
                parts: [{ text: systemInstruction }],
              },
              contents: [
                {
                  role: "user",
                  parts: [{ text: userPrompt }],
                },
              ],
              generationConfig: {
                temperature: 0.4,
                maxOutputTokens: 2048,
              },
            }),
          });

          const geminiJson = await geminiRes.json();
          if (!geminiRes.ok) {
            const errMsg = geminiJson?.error?.message || `Gemini API HTTP ${geminiRes.status}`;
            throw new Error(errMsg);
          }

          const analysisText =
            geminiJson?.candidates?.[0]?.content?.parts
              ?.map((p) => p.text || "")
              .join("")
              .trim() || "";

          if (!analysisText) {
            throw new Error("Gemini không trả về nội dung phân tích.");
          }

          const generatedAt = new Date().toISOString();

          // Lưu cache báo cáo tổng quan vào KV
          if (!customQuestion && env.LUCA_KV) {
            try {
              await env.LUCA_KV.put(
                AI_CACHE_KEY,
                JSON.stringify({
                  dataVersion,
                  generatedAt,
                  model: modelName,
                  analysis: analysisText,
                })
              );
            } catch (e) {}
          }

          return new Response(
            JSON.stringify({
              ok: true,
              cached: false,
              analysis: analysisText,
              generatedAt,
              model: modelName,
            }),
            { status: 200, headers: { "Content-Type": "application/json; charset=UTF-8" } }
          );
        } catch (err) {
          return new Response(
            JSON.stringify({
              ok: false,
              error: "Lỗi khi gọi Gemini AI: " + (err?.message || "Unknown"),
            }),
            { status: 500, headers: { "Content-Type": "application/json; charset=UTF-8" } }
          );
        }
      }
    }

    // =========================================================================
    // 9. API BẢNG GHI CHÚ BÀN GIAO CA GIA ĐÌNH (/api/handover-notes)
    // =========================================================================
    if (url.pathname === "/api/handover-notes") {
      const NOTES_KV_KEY = "luca_handover_notes_v1";
      const jsonHeaders = {
        "Content-Type": "application/json; charset=UTF-8",
        "Cache-Control": "no-store",
      };

      if (!env.LUCA_KV) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: "Chưa gắn KV Namespace (binding: LUCA_KV) trong wrangler.jsonc.",
          }),
          { status: 500, headers: jsonHeaders }
        );
      }

      const readNotes = async () => {
        try {
          const raw = await env.LUCA_KV.get(NOTES_KV_KEY, "json");
          return Array.isArray(raw) ? raw : [];
        } catch (e) {
          return [];
        }
      };

      const sortNotes = (list) =>
        list.slice().sort((a, b) => {
          // Ghi chú chưa xong nằm trên ghi chú đã xong
          if (Boolean(a.done) !== Boolean(b.done)) return a.done ? 1 : -1;
          // Trong cùng nhóm, ghi chú được ghim nằm trên cùng
          if (Boolean(a.pinned) !== Boolean(b.pinned)) return a.pinned ? -1 : 1;
          // Mới nhất lên trước
          return new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime();
        });

      // GET: Lấy toàn bộ danh sách ghi chú bàn giao ca
      if (request.method === "GET") {
        const notes = sortNotes(await readNotes());
        return new Response(JSON.stringify({ ok: true, notes }), {
          status: 200,
          headers: jsonHeaders,
        });
      }

      // POST: Thêm ghi chú bàn giao mới
      if (request.method === "POST") {
        try {
          const body = await request.json();
          const content = String(body?.content || "").trim().slice(0, 300);
          const author = String(body?.author || "Gia đình").trim().slice(0, 40);
          const allowedTags = ["milk", "sleep", "health", "general"];
          const tag = allowedTags.includes(body?.tag) ? body.tag : "general";
          const pinned = Boolean(body?.pinned);

          if (!content) {
            return new Response(
              JSON.stringify({ ok: false, error: "Vui lòng nhập nội dung ghi chú." }),
              { status: 400, headers: jsonHeaders }
            );
          }

          const notes = await readNotes();
          const newNote = {
            id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
            author,
            tag,
            content,
            pinned,
            done: false,
            createdAt: new Date().toISOString(),
          };

          // Giữ tối đa 50 ghi chú gần nhất để dữ liệu KV luôn nhẹ và nhanh
          const updated = sortNotes([newNote, ...notes]).slice(0, 50);
          await env.LUCA_KV.put(NOTES_KV_KEY, JSON.stringify(updated));

          return new Response(JSON.stringify({ ok: true, note: newNote, notes: updated }), {
            status: 200,
            headers: jsonHeaders,
          });
        } catch (err) {
          return new Response(
            JSON.stringify({ ok: false, error: "Lỗi lưu ghi chú: " + (err?.message || "Unknown") }),
            { status: 400, headers: jsonHeaders }
          );
        }
      }

      // PATCH: Đánh dấu đã xong (done) hoặc ghim/bỏ ghim (pinned)
      if (request.method === "PATCH") {
        try {
          const body = await request.json();
          const id = String(body?.id || "").trim();
          if (!id) {
            return new Response(
              JSON.stringify({ ok: false, error: "Thiếu mã ghi chú cần cập nhật." }),
              { status: 400, headers: jsonHeaders }
            );
          }

          const notes = await readNotes();
          let found = false;
          const updated = notes.map((item) => {
            if (item.id !== id) return item;
            found = true;
            const next = { ...item };
            if (typeof body.done === "boolean") {
              next.done = body.done;
              next.doneAt = body.done ? new Date().toISOString() : null;
              if (body.done) next.pinned = false;
            }
            if (typeof body.pinned === "boolean") {
              next.pinned = body.pinned;
            }
            return next;
          });

          if (!found) {
            return new Response(
              JSON.stringify({ ok: false, error: "Không tìm thấy ghi chú này." }),
              { status: 404, headers: jsonHeaders }
            );
          }

          const sorted = sortNotes(updated);
          await env.LUCA_KV.put(NOTES_KV_KEY, JSON.stringify(sorted));

          return new Response(JSON.stringify({ ok: true, notes: sorted }), {
            status: 200,
            headers: jsonHeaders,
          });
        } catch (err) {
          return new Response(
            JSON.stringify({ ok: false, error: "Lỗi cập nhật ghi chú: " + (err?.message || "Unknown") }),
            { status: 400, headers: jsonHeaders }
          );
        }
      }

      // DELETE: Xóa 1 ghi chú theo id hoặc dọn toàn bộ ghi chú đã xong (clearDone)
      if (request.method === "DELETE") {
        try {
          let body = {};
          try {
            body = await request.json();
          } catch (e) {}

          const id = String(body?.id || url.searchParams.get("id") || "").trim();
          const clearDone = Boolean(body?.clearDone || url.searchParams.get("clearDone") === "1");

          const notes = await readNotes();
          let updated = notes;

          if (clearDone) {
            updated = notes.filter((item) => !item.done);
          } else if (id) {
            updated = notes.filter((item) => item.id !== id);
          } else {
            return new Response(
              JSON.stringify({ ok: false, error: "Thiếu thông tin ghi chú cần xóa." }),
              { status: 400, headers: jsonHeaders }
            );
          }

          const sorted = sortNotes(updated);
          await env.LUCA_KV.put(NOTES_KV_KEY, JSON.stringify(sorted));

          return new Response(JSON.stringify({ ok: true, notes: sorted }), {
            status: 200,
            headers: jsonHeaders,
          });
        } catch (err) {
          return new Response(
            JSON.stringify({ ok: false, error: "Lỗi xóa ghi chú: " + (err?.message || "Unknown") }),
            { status: 400, headers: jsonHeaders }
          );
        }
      }
    }

    // =========================================================================
    // 9.5. API CẤU HÌNH & GỬI THỬ NHẮC LỊCH TELEGRAM (/api/telegram-reminder)
    // =========================================================================
    if (url.pathname === "/api/telegram-reminder") {
      const jsonHeaders = {
        "Content-Type": "application/json; charset=UTF-8",
        "Cache-Control": "no-store",
      };

      // Tùy chọn khóa riêng bằng biến bí mật ADMIN_PASS trên Cloudflare Dashboard
      const ADMIN_PASS = String(env.ADMIN_PASS || "").trim();
      const ADMIN_COOKIE_NAME = "luca_admin_auth";
      const adminToken = ADMIN_PASS
        ? await signToken(`authorized_luca_admin:${ADMIN_PASS}`)
        : "";
      const isAdminAuthed =
        !ADMIN_PASS || cookies[ADMIN_COOKIE_NAME] === adminToken;

      const hasTelegramSecrets = Boolean(
        String(env.TELEGRAM_BOT_TOKEN || "").trim() &&
          String(env.TELEGRAM_CHAT_ID || "").trim()
      );

      if (request.method === "GET") {
        if (ADMIN_PASS && !isAdminAuthed) {
          return new Response(
            JSON.stringify({
              ok: true,
              adminRequired: true,
              unlocked: false,
            }),
            { status: 200, headers: jsonHeaders }
          );
        }

        const settings = await readTelegramSettings(env);
        let lastLog = null;
        let webhookInfo = null;
        let webhookDebug = null;
        if (env.LUCA_KV) {
          try {
            lastLog = await env.LUCA_KV.get("luca_telegram_last_log_v1", "json");
          } catch (e) {}
          try {
            webhookInfo = await env.LUCA_KV.get("luca_telegram_webhook_v1", "json");
          } catch (e) {}
          try {
            webhookDebug = await env.LUCA_KV.get("luca_telegram_webhook_debug_v1", "json");
          } catch (e) {}
        }
        return new Response(
          JSON.stringify({
            ok: true,
            adminRequired: Boolean(ADMIN_PASS),
            unlocked: true,
            configured: hasTelegramSecrets,
            webhookConfigured: Boolean(webhookInfo?.active),
            webhookUpdatedAt: webhookInfo?.updatedAt || null,
            webhookUrl: webhookInfo?.url || null,
            webhookDebug,
            settings,
            lastLog,
          }),
          { status: 200, headers: jsonHeaders }
        );
      }

      if (request.method === "POST") {
        try {
          const body = await request.json();
          const action = String(body?.action || "test");

          if (action === "unlock_admin") {
            if (!ADMIN_PASS) {
              return new Response(
                JSON.stringify({ ok: true, adminRequired: false, unlocked: true }),
                { status: 200, headers: jsonHeaders }
              );
            }
            const inputAdminPass = String(body?.password || "").trim();
            if (!inputAdminPass || inputAdminPass !== ADMIN_PASS) {
              return new Response(
                JSON.stringify({ ok: false, error: "Mật khẩu quản trị chưa đúng." }),
                { status: 403, headers: jsonHeaders }
              );
            }
            return new Response(
              JSON.stringify({ ok: true, adminRequired: true, unlocked: true }),
              {
                status: 200,
                headers: {
                  ...jsonHeaders,
                  "Set-Cookie": `${ADMIN_COOKIE_NAME}=${adminToken}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=7776000`,
                },
              }
            );
          }

          if (action === "lock_admin") {
            return new Response(JSON.stringify({ ok: true, locked: true }), {
              status: 200,
              headers: {
                ...jsonHeaders,
                "Set-Cookie": `${ADMIN_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
              },
            });
          }

          if (ADMIN_PASS && !isAdminAuthed) {
            return new Response(
              JSON.stringify({
                ok: false,
                adminRequired: true,
                error: "Cần mở khóa bằng mật khẩu quản trị (ADMIN_PASS).",
              }),
              { status: 403, headers: jsonHeaders }
            );
          }

          if (action === "save_settings") {
            if (!env.LUCA_KV) {
              return new Response(
                JSON.stringify({ ok: false, error: "Chưa gắn KV Namespace LUCA_KV." }),
                { status: 500, headers: jsonHeaders }
              );
            }
            const nextSettings = {
              enabled: body.enabled !== false,
              remindVitamins: body.remindVitamins !== false,
              remindMilestones: body.remindMilestones !== false,
              eveningSummary: body.eveningSummary !== false,
            };
            await env.LUCA_KV.put("luca_telegram_settings_v1", JSON.stringify(nextSettings));
            return new Response(JSON.stringify({ ok: true, settings: nextSettings }), {
              status: 200,
              headers: jsonHeaders,
            });
          }

          if (!hasTelegramSecrets) {
            return new Response(
              JSON.stringify({
                ok: false,
                error: "Chưa cấu hình TELEGRAM_BOT_TOKEN và TELEGRAM_CHAT_ID trên Cloudflare Dashboard.",
              }),
              { status: 400, headers: jsonHeaders }
            );
          }

          if (action === "test") {
            const nowVn = new Date(Date.now() + 7 * 60 * 60 * 1000);
            const pad = (n) => String(n).padStart(2, "0");
            const stamp = `${pad(nowVn.getUTCHours())}:${pad(nowVn.getUTCMinutes())} ngày ${pad(nowVn.getUTCDate())}/${pad(nowVn.getUTCMonth() + 1)}/${nowVn.getUTCFullYear()}`;
            await sendTelegramMessage(
              env,
              `✅ <b>Kết nối Telegram Bot thành công!</b>\n\n` +
                `Trợ lý Bé Luca đã sẵn sàng nhắc lịch tự động lúc <b>09:00 • 15:00 • 21:00</b> hằng ngày.\n` +
                `<i>Thời gian gửi thử: ${stamp}</i>`
            );
            return new Response(
              JSON.stringify({ ok: true, message: "Đã gửi tin nhắn thử nghiệm tới Telegram!" }),
              { status: 200, headers: jsonHeaders }
            );
          }

          if (action === "check_webhook") {
            const token = String(env.TELEGRAM_BOT_TOKEN || "").trim();
            const infoRes = await fetch(
              `https://api.telegram.org/bot${encodeURIComponent(token)}/getWebhookInfo`
            );
            const infoData = await infoRes.json();
            if (!infoRes.ok || !infoData?.ok) {
              throw new Error(infoData?.description || "Không lấy được thông tin Webhook từ Telegram.");
            }
            let webhookDebug = null;
            if (env.LUCA_KV) {
              try {
                webhookDebug = await env.LUCA_KV.get("luca_telegram_webhook_debug_v1", "json");
              } catch (e) {}
            }
            return new Response(
              JSON.stringify({
                ok: true,
                webhookInfo: infoData.result || {},
                webhookDebug,
                expectedOrigin: url.origin,
                message: "Đã kiểm tra trạng thái Webhook từ Telegram!",
              }),
              { status: 200, headers: jsonHeaders }
            );
          }

          if (action === "setup_webhook") {
            const token = String(env.TELEGRAM_BOT_TOKEN || "").trim();
            const secretToken = await deriveTelegramWebhookSecret(env);
            const webhookUrl = `${url.origin}/api/telegram-webhook`;

            const setWhRes = await fetch(
              `https://api.telegram.org/bot${encodeURIComponent(token)}/setWebhook`,
              {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  url: webhookUrl,
                  secret_token: secretToken,
                  allowed_updates: ["message", "callback_query"],
                  drop_pending_updates: true,
                }),
              }
            );
            const setWhData = await setWhRes.json();
            if (!setWhRes.ok || !setWhData?.ok) {
              throw new Error(setWhData?.description || "Không thể đăng ký Webhook Telegram.");
            }

            // Cài sẵn menu lệnh "/" cho cả chat riêng lẫn nhóm gia đình
            const botCommands = [
              { command: "menu", description: "Mở bảng nút bấm chọn nhanh (nên ghim trong nhóm)" },
              { command: "homnay", description: "Tổng kết sữa, ngủ, tã, vitamin hôm nay" },
              { command: "dubao", description: "Dự đoán giờ cữ bú & giấc ngủ tiếp theo" },
              { command: "vitamin", description: "Kiểm tra nhanh lịch uống Vitamin hôm nay" },
              { command: "ghichu", description: "Thêm ghi chú lên Bảng Bàn Giao Ca web" },
              { command: "bangiao", description: "Xem & đánh dấu xong ghi chú bàn giao" },
              { command: "hoi", description: "Hỏi Trợ lý Gemini AI về bé Luca" },
              { command: "help", description: "Xem hướng dẫn các lệnh nhanh" },
            ];
            await Promise.all([
              fetch(
                `https://api.telegram.org/bot${encodeURIComponent(token)}/setMyCommands`,
                {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ commands: botCommands }),
                }
              ),
              fetch(
                `https://api.telegram.org/bot${encodeURIComponent(token)}/setMyCommands`,
                {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({
                    commands: botCommands,
                    scope: { type: "all_group_chats" },
                  }),
                }
              ),
            ]).catch(() => {});

            if (env.LUCA_KV) {
              try {
                await env.LUCA_KV.put(
                  "luca_telegram_webhook_v1",
                  JSON.stringify({
                    active: true,
                    url: webhookUrl,
                    updatedAt: new Date().toISOString(),
                  })
                );
              } catch (e) {}
            }

            await sendTelegramMessage(
              env,
              `👶 <b>Bảng điều khiển Trợ lý Bé Luca</b>`,
              null,
              { reply_markup: buildTelegramMainMenuKeyboard(env) }
            );

            return new Response(
              JSON.stringify({
                ok: true,
                webhookConfigured: true,
                message: "Đã cập nhật Menu nút bấm & Telegram 2 chiều thành công!",
              }),
              { status: 200, headers: jsonHeaders }
            );
          }

          if (action === "send_daily_now") {
            const res = await runScheduledTelegramCheck(env, "0 14 * * *", true);
            return new Response(
              JSON.stringify({
                ok: true,
                sent: res.sent,
                message: res.sent
                  ? "Đã gửi bản tin tổng kết hôm nay tới Telegram!"
                  : res.reason || "Không có nội dung cần gửi.",
              }),
              { status: 200, headers: jsonHeaders }
            );
          }

          return new Response(
            JSON.stringify({ ok: false, error: `Hành động không hợp lệ: ${action}` }),
            { status: 400, headers: jsonHeaders }
          );
        } catch (err) {
          return new Response(
            JSON.stringify({
              ok: false,
              error: "Lỗi Telegram API: " + (err?.message || "Unknown"),
            }),
            { status: 500, headers: jsonHeaders }
          );
        }
      }
    }

    // 10. Trả về các tệp giao diện tĩnh (HTML, CSS, ảnh, JSON...) trong thư mục /public
    return env.ASSETS.fetch(request);
  },

  // ===========================================================================
  // CLOUDFLARE CRON TRIGGER: TỰ ĐỘNG QUÉT NHẮC LỊCH TELEGRAM (09:00, 15:00, 21:00 VN)
  // ===========================================================================
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      runScheduledTelegramCheck(env, event.cron, false).catch((err) => {
        console.error("Scheduled Telegram reminder error:", err);
      })
    );
  },
};

// =============================================================================
// CÁC HÀM HỖ TRỢ TELEGRAM BOT & NHẮC LỊCH TỰ ĐỘNG
// =============================================================================
async function readTelegramSettings(env) {
  const defaults = {
    enabled: true,
    remindVitamins: true,
    remindMilestones: true,
    eveningSummary: true,
  };
  if (!env.LUCA_KV) return defaults;
  try {
    const saved = await env.LUCA_KV.get("luca_telegram_settings_v1", "json");
    if (saved && typeof saved === "object") {
      return { ...defaults, ...saved };
    }
  } catch (e) {}
  return defaults;
}

async function sendTelegramMessage(env, htmlText, targetChatId = null, extraParams = {}) {
  const token = String(env.TELEGRAM_BOT_TOKEN || "").trim();
  const primaryChatId = String(env.TELEGRAM_CHAT_ID || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)[0];
  const chatId = String(targetChatId || primaryChatId || "").trim();
  if (!token || !chatId) {
    throw new Error("Thiếu TELEGRAM_BOT_TOKEN hoặc TELEGRAM_CHAT_ID.");
  }

  const tgUrl = `https://api.telegram.org/bot${encodeURIComponent(token)}/sendMessage`;
  const res = await fetch(tgUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      text: htmlText,
      parse_mode: "HTML",
      disable_web_page_preview: true,
      ...extraParams,
    }),
  });

  const data = await res.json();
  if (!res.ok || !data?.ok) {
    throw new Error(data?.description || `Telegram HTTP ${res.status}`);
  }
  return data;
}

async function editTelegramMessage(env, chatId, messageId, htmlText, replyMarkup = undefined) {
  const token = String(env.TELEGRAM_BOT_TOKEN || "").trim();
  if (!token || !chatId || !messageId) return { ok: false };

  const body = {
    chat_id: chatId,
    message_id: messageId,
    text: htmlText,
    parse_mode: "HTML",
    disable_web_page_preview: true,
  };
  if (replyMarkup) body.reply_markup = replyMarkup;

  const res = await fetch(
    `https://api.telegram.org/bot${encodeURIComponent(token)}/editMessageText`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }
  );
  const data = await res.json();
  if (!res.ok || !data?.ok) {
    const desc = String(data?.description || "");
    if (/message is not modified/i.test(desc)) {
      return { ok: true, notModified: true };
    }
    throw new Error(desc || `Telegram edit HTTP ${res.status}`);
  }
  return data;
}

async function answerCallbackQuery(env, callbackQueryId, text = "", showAlert = false) {
  const token = String(env.TELEGRAM_BOT_TOKEN || "").trim();
  if (!token || !callbackQueryId) return;
  try {
    await fetch(
      `https://api.telegram.org/bot${encodeURIComponent(token)}/answerCallbackQuery`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          callback_query_id: callbackQueryId,
          text: String(text || "").slice(0, 190),
          show_alert: Boolean(showAlert),
        }),
      }
    );
  } catch (e) {}
}

function buildTelegramMainMenuKeyboard(env) {
  const rows = [
    [
      { text: "📊 Hôm nay", callback_data: "cmd:homnay" },
      { text: "⏱️ Dự đoán cữ tới", callback_data: "cmd:dubao" },
    ],
    [
      { text: "📋 Xem bàn giao", callback_data: "cmd:bangiao" },
      { text: "📝 Thêm ghi chú", callback_data: "prompt:ghichu" },
    ],
    [
      { text: "💊 Check Vitamin", callback_data: "cmd:vitamin" },
      { text: "🤖 Hỏi Gemini AI", callback_data: "prompt:hoi" },
    ],
  ];
  return { inline_keyboard: rows };
}

function buildQuickFollowupKeyboard(refreshCallback = null) {
  const row = [];
  if (refreshCallback) {
    row.push({ text: "🔄 Cập nhật mới", callback_data: refreshCallback });
  }
  row.push({ text: "📱 Hiện Menu", callback_data: "cmd:menu" });
  return { inline_keyboard: [row] };
}

function isAllowedTelegramChat(env, chat) {
  if (!chat?.id) return { ok: false, incomingChatId: null, incomingChatUsername: null, allowedChatIds: [] };
  const allowedChatIds = String(env.TELEGRAM_CHAT_ID || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const incomingChatId = String(chat.id);
  const incomingChatUsername = chat.username
    ? `@${String(chat.username).trim().toLowerCase()}`
    : "";
  const ok = allowedChatIds.some(
    (id) =>
      id === incomingChatId ||
      (incomingChatUsername && id.toLowerCase() === incomingChatUsername)
  );
  return {
    ok,
    incomingChatId,
    incomingChatUsername: incomingChatUsername || null,
    allowedChatIds,
  };
}

async function readSharedTelegramContext(env) {
  let kvRecord = null;
  let handoverNotes = [];
  if (env.LUCA_KV) {
    try {
      kvRecord = await env.LUCA_KV.get("embe_master_json", "json");
    } catch (e) {}
    try {
      const notesRaw = await env.LUCA_KV.get("luca_handover_notes_v1", "json");
      if (Array.isArray(notesRaw)) handoverNotes = notesRaw;
    } catch (e) {}
  }
  return { kvRecord, handoverNotes };
}

function sortHandoverNotes(list) {
  return list.slice().sort((a, b) => {
    if (Boolean(a.done) !== Boolean(b.done)) return a.done ? 1 : -1;
    if (Boolean(a.pinned) !== Boolean(b.pinned)) return a.pinned ? -1 : 1;
    return new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime();
  });
}

function buildPredictionMessageText(kvRecord) {
  const pred = computeLucaLivePrediction(kvRecord?.data, Date.now());
  const VN_OFFSET_MS = 7 * 60 * 60 * 1000;
  const pad = (n) => String(n).padStart(2, "0");
  const syncStamp = kvRecord?.uploadedAt
    ? (() => {
        const d = new Date(new Date(kvRecord.uploadedAt).getTime() + VN_OFFSET_MS);
        return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} ngày ${pad(d.getUTCDate())}/${pad(d.getUTCMonth() + 1)}`;
      })()
    : "chưa rõ";
  return (
    `⏱️ <b>Dự đoán nhịp sinh hoạt của Luca</b>\n<i>(Đồng bộ embé: ${syncStamp})</i>\n\n` +
    formatPredictionBlockForTelegram(pred)
  );
}

function buildVitaminStatusText(kvRecord) {
  const rawData = kvRecord?.data;
  if (!rawData || !Array.isArray(rawData.activities)) {
    return "⚠️ Chưa có dữ liệu embé trong Cloudflare KV để kiểm tra Vitamin.";
  }

  const VN_OFFSET_MS = 7 * 60 * 60 * 1000;
  const pad = (n) => String(n).padStart(2, "0");
  const nowVn = new Date(Date.now() + VN_OFFSET_MS);
  const nowVnMins = nowVn.getUTCHours() * 60 + nowVn.getUTCMinutes();
  const todayKey = `${nowVn.getUTCFullYear()}-${pad(nowVn.getUTCMonth() + 1)}-${pad(nowVn.getUTCDate())}`;
  const todayLabel = `${pad(nowVn.getUTCDate())}/${pad(nowVn.getUTCMonth() + 1)}/${nowVn.getUTCFullYear()}`;
  const toVnDateKey = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  };
  const toVnTime = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  };
  const minsToHHMM = (mins) => `${pad(Math.floor(mins / 60))}:${pad(mins % 60)}`;

  const medSchedules = (rawData.medicationSchedules || [])
    .filter((m) => m.data && !m.data.deletedAt && m.data.enabled)
    .map((m) => ({ id: m.id, ...m.data }));

  if (medSchedules.length === 0) {
    return `💊 <b>Lịch Vitamin hôm nay (${todayLabel})</b>\n\nChưa có lịch nhắc Vitamin nào đang bật trên app embé.`;
  }

  const todayMeds = rawData.activities
    .filter((i) => i && i.data && !i.data.deletedAt && i.data.type === "medication" && i.data.startAt)
    .map((i) => i.data)
    .filter((a) => toVnDateKey(a.startAt) === todayKey);

  const lines = medSchedules.map((m) => {
    const sName = String(m.name || "").trim().toLowerCase();
    const firstMin = m.timesMinutes?.[0] ?? 480;
    const schedStr = (m.timesMinutes || [firstMin]).map(minsToHHMM).join(", ");
    const taken = todayMeds.find((dm) => {
      if (m.id && dm.payload?.scheduleId === m.id) return true;
      const logName = String(dm.payload?.name || "").trim().toLowerCase();
      return logName && sName && (logName.includes(sName) || sName.includes(logName));
    });

    if (taken) {
      return `✅ <b>${escapeTgHtml(m.name)}</b> — đã uống lúc <b>${toVnTime(taken.startAt)}</b>`;
    }
    if (nowVnMins >= firstMin) {
      return `⚠️ <b>${escapeTgHtml(m.name)}</b> — quá giờ <b>${schedStr}</b>, chưa ghi nhận!`;
    }
    return `⏰ <b>${escapeTgHtml(m.name)}</b> — lịch <b>${schedStr}</b> (chưa đến giờ)`;
  });

  const syncNote = kvRecord?.uploadedAt
    ? `<i>(Cập nhật lúc ${toVnTime(new Date(kvRecord.uploadedAt).getTime())})</i>`
    : "";

  return `💊 <b>Tình trạng Vitamin của Luca (${todayLabel})</b>\n${syncNote}\n\n${lines.join("\n")}`;
}

function buildTodaySummaryText(kvRecord) {
  const rawData = kvRecord?.data;
  if (!rawData || !Array.isArray(rawData.activities)) {
    return "⚠️ Chưa có dữ liệu embé trong Cloudflare KV.";
  }

  const VN_OFFSET_MS = 7 * 60 * 60 * 1000;
  const pad = (n) => String(n).padStart(2, "0");
  const nowVn = new Date(Date.now() + VN_OFFSET_MS);
  const todayKey = `${nowVn.getUTCFullYear()}-${pad(nowVn.getUTCMonth() + 1)}-${pad(nowVn.getUTCDate())}`;
  const todayLabel = `${pad(nowVn.getUTCDate())}/${pad(nowVn.getUTCMonth() + 1)}/${nowVn.getUTCFullYear()}`;
  const toVnDateKey = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  };
  const toVnTime = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  };

  const active = rawData.activities
    .filter((i) => i && i.data && !i.data.deletedAt && i.data.startAt)
    .map((i) => ({ id: i.id, ...i.data }));
  const todayItems = active.filter((a) => toVnDateKey(a.startAt) === todayKey);

  let totalMl = 0, bottleCount = 0, nursingMins = 0, sleepMins = 0, sleepCount = 0;
  let wetCount = 0, dirtyCount = 0;
  for (const a of todayItems) {
    if (a.type === "bottle") {
      totalMl += Number(a.payload?.amountMl || 0);
      bottleCount++;
    } else if (a.type === "nursing") {
      nursingMins += Math.round(
        (Number(a.payload?.leftSeconds || 0) + Number(a.payload?.rightSeconds || 0)) / 60
      );
    } else if (a.type === "sleep") {
      sleepCount++;
      if (a.endAt && a.endAt > a.startAt) sleepMins += Math.round((a.endAt - a.startAt) / 60000);
    } else if (a.type === "diaper") {
      if (a.payload?.wet) wetCount++;
      if (a.payload?.dirty) dirtyCount++;
    }
  }

  const todayMeds = todayItems.filter((a) => a.type === "medication");
  const medSchedules = (rawData.medicationSchedules || [])
    .filter((m) => m.data && !m.data.deletedAt && m.data.enabled)
    .map((m) => ({ id: m.id, ...m.data }));

  const medStatus = medSchedules
    .map((m) => {
      const sName = String(m.name || "").trim().toLowerCase();
      const taken = todayMeds.find((dm) => {
        if (m.id && dm.payload?.scheduleId === m.id) return true;
        const logName = String(dm.payload?.name || "").trim().toLowerCase();
        return logName && sName && (logName.includes(sName) || sName.includes(logName));
      });
      return taken
        ? `✅ ${escapeTgHtml(m.name)} (${toVnTime(taken.startAt)})`
        : `⚠️ ${escapeTgHtml(m.name)} (chưa ghi)`;
    })
    .join(" | ");

  const pred = computeLucaLivePrediction(rawData, Date.now());
  const sH = Math.floor(sleepMins / 60);
  const sM = sleepMins % 60;
  const syncNote = kvRecord?.uploadedAt
    ? `<i>(Cập nhật lúc ${toVnTime(new Date(kvRecord.uploadedAt).getTime())})</i>`
    : "";

  let reply =
    `📊 <b>Tình hình bé Luca hôm nay (${todayLabel})</b>\n${syncNote}\n\n` +
    `🍼 <b>Tổng sữa:</b> ${totalMl} ml (${bottleCount} cữ bình${nursingMins > 0 ? `, ${nursingMins}p ti mẹ` : ""})\n` +
    `😴 <b>Giấc ngủ:</b> ${sH}g ${pad(sM)}p (${sleepCount} giấc)\n` +
    `🧷 <b>Thay tã:</b> ${wetCount} ướt • ${dirtyCount} bẩn`;

  if (medStatus) reply += `\n💊 <b>Vitamin:</b> ${medStatus}`;
  reply += `\n\n${formatPredictionBlockForTelegram(pred)}`;
  return reply;
}

function buildHandoverListMessage(handoverNotes) {
  const activeNotes = sortHandoverNotes(handoverNotes).filter((n) => !n.done).slice(0, 8);
  const keyboardRows = [];

  if (activeNotes.length === 0) {
    keyboardRows.push([
      { text: "📝 Thêm ghi chú", callback_data: "prompt:ghichu" },
      { text: "📱 Hiện Menu", callback_data: "cmd:menu" },
    ]);
    return {
      text: `📋 <b>Bảng Bàn Giao Ca hiện đang trống.</b>\nBấm nút <b>Thêm ghi chú</b> bên dưới để dặn dò người đổi ca nhé!`,
      replyMarkup: { inline_keyboard: keyboardRows },
    };
  }

  const lines = activeNotes.map(
    (n, idx) => `${idx + 1}. ${n.pinned ? "📌 " : ""}<b>${escapeTgHtml(n.author)}:</b> ${escapeTgHtml(n.content)}`
  );

  // Nút tích hoàn thành nhanh cho tối đa 6 ghi chú đầu (giữ gọn 2 nút/hàng)
  const doneBtns = activeNotes.slice(0, 6).map((n, idx) => ({
    text: `✅ Xong #${idx + 1}`,
    callback_data: `nd:${n.id}`,
  }));
  for (let i = 0; i < doneBtns.length; i += 2) {
    keyboardRows.push(doneBtns.slice(i, i + 2));
  }

  keyboardRows.push([
    { text: "📝 Thêm ghi chú", callback_data: "prompt:ghichu" },
    { text: "🔄 Làm mới", callback_data: "ref:bangiao" },
  ]);
  keyboardRows.push([{ text: "📱 Hiện Menu", callback_data: "cmd:menu" }]);

  return {
    text:
      `📋 <b>Ghi chú bàn giao ca đang mở (${activeNotes.length}):</b>\n\n` +
      `${lines.join("\n")}\n\n` +
      `<i>Bấm nút <b>✅ Xong #</b> để gạch ngang sau khi xử lý xong.</i>`,
    replyMarkup: { inline_keyboard: keyboardRows },
  };
}

async function saveHandoverNoteFromTelegram(env, handoverNotes, senderName, argText, incomingChatId) {
  if (!env.LUCA_KV) {
    await sendTelegramMessage(env, "⚠️ Chưa kết nối Cloudflare KV để lưu ghi chú.", incomingChatId);
    return;
  }

  const pinned = /#ghim\b/i.test(argText);
  const cleanContent = argText.replace(/#ghim\b/gi, "").trim().slice(0, 300);
  if (!cleanContent) {
    await sendTelegramMessage(env, "⚠️ Nội dung ghi chú đang trống, bạn nhập lại nhé!", incomingChatId);
    return;
  }

  const lower = cleanContent.toLowerCase();
  let tag = "general";
  if (/(sữa|bình|bú|trớ|hút|vắt)/i.test(lower)) tag = "milk";
  else if (/(ngủ|thức|nôi|chũn|giấc)/i.test(lower)) tag = "sleep";
  else if (/(thuốc|vitamin|d3|biogaia|sốt|tã|bỉm|tiêm|khám)/i.test(lower)) tag = "health";

  const newNote = {
    id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
    author: senderName.slice(0, 40),
    tag,
    content: cleanContent,
    pinned,
    done: false,
    createdAt: new Date().toISOString(),
  };

  const sorted = sortHandoverNotes([newNote, ...handoverNotes]).slice(0, 50);
  await env.LUCA_KV.put("luca_handover_notes_v1", JSON.stringify(sorted));

  await sendTelegramMessage(
    env,
    `✅ <b>Đã lưu lên Bảng Bàn Giao Ca!</b>\n` +
      `${pinned ? "📌 " : "• "}<b>${escapeTgHtml(senderName)}:</b> ${escapeTgHtml(cleanContent)}`,
    incomingChatId,
    {
      reply_markup: {
        inline_keyboard: [
          [
            { text: "📋 Xem bàn giao", callback_data: "cmd:bangiao" },
            { text: "📱 Hiện Menu", callback_data: "cmd:menu" },
          ],
        ],
      },
    }
  );
}

async function sendTelegramTyping(env, chatId) {
  const token = String(env.TELEGRAM_BOT_TOKEN || "").trim();
  if (!token || !chatId) return;
  try {
    await fetch(
      `https://api.telegram.org/bot${encodeURIComponent(token)}/sendChatAction`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: chatId, action: "typing" }),
      }
    );
  } catch (e) {}
}

async function deriveTelegramWebhookSecret(env) {
  if (env.TELEGRAM_WEBHOOK_SECRET && String(env.TELEGRAM_WEBHOOK_SECRET).trim()) {
    return String(env.TELEGRAM_WEBHOOK_SECRET).trim();
  }
  const seed = `${String(env.TELEGRAM_BOT_TOKEN || "").trim()}:${String(
    env.FAMILY_PASS || "luca"
  ).trim()}:luca_tg_webhook_v1`;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(seed));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 48);
}

async function saveTelegramWebhookDebug(env, payload) {
  if (!env.LUCA_KV) return;
  try {
    await env.LUCA_KV.put(
      "luca_telegram_webhook_debug_v1",
      JSON.stringify({
        at: new Date().toISOString(),
        ...payload,
      })
    );
  } catch (e) {}
}

function escapeTgHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function markdownToTelegramHtml(mdText) {
  const escaped = escapeTgHtml(mdText);
  return escaped
    .replace(/^#{2,3}\s+(.+)$/gm, "\n<b>$1</b>")
    .replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")
    .replace(/\*(.+?)\*/g, "<i>$1</i>")
    .replace(/^\s*[-*]\s+/gm, "• ")
    .replace(/\n{3,}/g, "\n\n")
    .trim()
    .slice(0, 3900);
}

// =============================================================================
// BỘ DỰ ĐOÁN CỮ BÚ & GIẤC NGỦ KẾ TIẾP (DÙNG CHUNG CHO TELEGRAM BOT & AI)
// =============================================================================
function computeLucaLivePrediction(rawData, nowMs = Date.now()) {
  const VN_OFFSET_MS = 7 * 60 * 60 * 1000;
  const pad = (n) => String(n).padStart(2, "0");
  const toVnTime = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  };
  const toVnShortDate = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${pad(d.getUTCDate())}/${pad(d.getUTCMonth() + 1)}`;
  };
  const fmtMins = (mins) => {
    const abs = Math.max(0, Math.round(mins));
    const h = Math.floor(abs / 60);
    const m = abs % 60;
    if (h > 0 && m > 0) return `${h}g ${pad(m)}p`;
    if (h > 0) return `${h} giờ`;
    return `${m} phút`;
  };

  if (!rawData || !Array.isArray(rawData.activities)) return null;

  const active = rawData.activities
    .filter((i) => i && i.data && !i.data.deletedAt && i.data.startAt)
    .map((i) => i.data)
    .sort((a, b) => b.startAt - a.startAt);

  if (active.length === 0) return null;

  // 1) Tính tuổi theo ngày để xác định cửa sổ thức chuẩn
  const dobUtcMs = Date.UTC(2026, 10, 24);
  const ageDays = Math.max(0, Math.floor((nowMs + VN_OFFSET_MS - dobUtcMs) / 86400000));
  let wakeMin = 35, wakeMax = 45;
  if (ageDays > 180) { wakeMin = 120; wakeMax = 180; }
  else if (ageDays > 120) { wakeMin = 90; wakeMax = 120; }
  else if (ageDays > 56) { wakeMin = 60; wakeMax = 90; }
  else if (ageDays > 28) { wakeMin = 45; wakeMax = 60; }

  // 2) Dự đoán cữ bú tiếp theo dựa trên trung bình 3 ngày gần nhất của chính Luca
  const feeds = active.filter((a) => a.type === "bottle" || a.type === "nursing");
  let feedPrediction = null;
  if (feeds.length > 0) {
    const lastFeed = feeds[0];
    const cutoff3d = lastFeed.startAt - 3 * 86400000;
    const recentFeedsAsc = feeds
      .filter((f) => f.startAt >= cutoff3d)
      .slice()
      .sort((a, b) => a.startAt - b.startAt);

    const intervals = [];
    for (let i = 1; i < recentFeedsAsc.length; i++) {
      const diffMins = (recentFeedsAsc[i].startAt - recentFeedsAsc[i - 1].startAt) / 60000;
      if (diffMins >= 60 && diffMins <= 360) intervals.push(diffMins);
    }

    const avgIntervalMins =
      intervals.length >= 2
        ? Math.round(intervals.reduce((s, v) => s + v, 0) / intervals.length)
        : 165; // Mặc định 2g45p

    const nextFeedMs = lastFeed.startAt + avgIntervalMins * 60000;
    const diffToNextMins = Math.round((nextFeedMs - nowMs) / 60000);
    const hoursSinceLast = (nowMs - lastFeed.startAt) / 3600000;
    const isStale = hoursSinceLast > 8;

    const lastDetail =
      lastFeed.type === "bottle"
        ? `${lastFeed.payload?.amountMl || 0} ml`
        : `${Math.round(
            (Number(lastFeed.payload?.leftSeconds || 0) +
              Number(lastFeed.payload?.rightSeconds || 0)) /
              60
          )}p ti mẹ`;

    feedPrediction = {
      lastTime: toVnTime(lastFeed.startAt),
      lastDate: toVnShortDate(lastFeed.startAt),
      lastDetail,
      avgIntervalMins,
      avgIntervalText: fmtMins(avgIntervalMins),
      nextTime: toVnTime(nextFeedMs),
      diffToNextMins,
      isStale,
      statusText: isStale
        ? `Đồng bộ gần nhất ${toVnTime(lastFeed.startAt)} (${toVnShortDate(lastFeed.startAt)})`
        : diffToNextMins > 15
        ? `Còn ${fmtMins(diffToNextMins)}`
        : diffToNextMins >= -10
        ? "Sắp đến cữ bú"
        : `Quá dự kiến ${fmtMins(Math.abs(diffToNextMins))}`,
    };
  }

  // 3) Dự đoán giấc ngủ tiếp theo hoặc theo dõi giấc đang ngủ
  const sleeps = active.filter((a) => a.type === "sleep");
  let sleepPrediction = null;
  if (sleeps.length > 0) {
    const lastSleep = sleeps[0];
    if (!lastSleep.endAt && nowMs - lastSleep.startAt < 12 * 3600000) {
      const sleepingMins = Math.max(1, Math.round((nowMs - lastSleep.startAt) / 60000));
      sleepPrediction = {
        mode: "sleeping",
        sinceTime: toVnTime(lastSleep.startAt),
        sleepingMins,
        sleepingText: fmtMins(sleepingMins),
        wakeWindowText: `${wakeMin}–${wakeMax}p`,
        statusText: `Đang ngủ được ${fmtMins(sleepingMins)} (từ ${toVnTime(lastSleep.startAt)})`,
      };
    } else {
      const wakeMs = lastSleep.endAt || lastSleep.startAt;
      const awakeMins = Math.max(0, Math.round((nowMs - wakeMs) / 60000));
      const isStale = (nowMs - wakeMs) / 3600000 > 8;
      const napStartMs = wakeMs + wakeMin * 60000;
      const napEndMs = wakeMs + wakeMax * 60000;

      sleepPrediction = {
        mode: isStale ? "stale" : "awake",
        wokeTime: toVnTime(wakeMs),
        wokeDate: toVnShortDate(wakeMs),
        awakeMins,
        awakeText: fmtMins(awakeMins),
        napWindow: `${toVnTime(napStartMs)} – ${toVnTime(napEndMs)}`,
        wakeWindowText: `${wakeMin}–${wakeMax}p`,
        statusText: isStale
          ? `Giấc gần nhất dậy lúc ${toVnTime(wakeMs)} (${toVnShortDate(wakeMs)})`
          : awakeMins < wakeMin - 10
          ? `Đã thức ${fmtMins(awakeMins)} • Đang tỉnh táo`
          : awakeMins <= wakeMax
          ? `Đã thức ${fmtMins(awakeMins)} • Chuẩn bị dỗ ngủ`
          : `Đã thức ${fmtMins(awakeMins)} • Chạm ngưỡng thức, dỗ ngủ ngay`,
      };
    }
  }

  return { ageDays, wakeWindow: `${wakeMin}–${wakeMax}p`, feed: feedPrediction, sleep: sleepPrediction };
}

function formatPredictionBlockForTelegram(pred) {
  if (!pred) return "Chưa có đủ dữ liệu embé để dự đoán cữ bú & giấc ngủ.";
  const parts = [];
  if (pred.feed) {
    parts.push(
      `🍼 <b>Cữ bú kế tiếp:</b> ${
        pred.feed.isStale
          ? `${pred.feed.statusText} (${pred.feed.lastDetail})`
          : `<b>~${pred.feed.nextTime}</b> (${pred.feed.statusText})\n   <i>Cữ gần nhất: ${pred.feed.lastTime} (${pred.feed.lastDetail}) • TB giãn cữ ${pred.feed.avgIntervalText}</i>`
      }`
    );
  }
  if (pred.sleep) {
    if (pred.sleep.mode === "sleeping") {
      parts.push(`😴 <b>Giấc ngủ:</b> <b>${pred.sleep.statusText}</b>`);
    } else if (pred.sleep.mode === "stale") {
      parts.push(`😴 <b>Giấc ngủ:</b> ${pred.sleep.statusText}`);
    } else {
      parts.push(
        `😴 <b>Giấc ngủ kế tiếp:</b> <b>${pred.sleep.napWindow}</b>\n   <i>${pred.sleep.statusText} (ngưỡng thức ${pred.sleep.wakeWindowText})</i>`
      );
    }
  }
  return parts.join("\n");
}

// =============================================================================
// XỬ LÝ TIN NHẮN 2 CHIỀU TỪ TELEGRAM WEBHOOK
// =============================================================================
async function handleTelegramWebhookUpdate(env, update) {
  // =========================================================================
  // A. XỬ LÝ BẤM NÚT TRÊN MENU INLINE (callback_query)
  // =========================================================================
  const cq = update?.callback_query;
  if (cq && cq.id && cq.message?.chat?.id) {
    const auth = isAllowedTelegramChat(env, cq.message.chat);
    if (!auth.ok) {
      await answerCallbackQuery(env, cq.id, "Nhóm chưa được cấp quyền.", true);
      await saveTelegramWebhookDebug(env, {
        status: "chat_not_allowed",
        source: "callback_query",
        incomingChatId: auth.incomingChatId,
        allowedChatIds: auth.allowedChatIds,
        data: String(cq.data || "").slice(0, 60),
      });
      return;
    }

    const incomingChatId = auth.incomingChatId;
    const messageId = cq.message.message_id;
    const cbData = String(cq.data || "");
    const clickerName =
      [cq.from?.first_name, cq.from?.last_name].filter(Boolean).join(" ").trim() ||
      cq.from?.username ||
      "Gia đình";

    try {
      if (cbData === "cmd:menu") {
        await answerCallbackQuery(env, cq.id, "Đang mở Menu...");
        await sendTelegramMessage(
          env,
          `👶 <b>Bảng điều khiển Trợ lý Bé Luca</b>`,
          incomingChatId,
          { reply_markup: buildTelegramMainMenuKeyboard(env) }
        );
        await saveTelegramWebhookDebug(env, { status: "replied_cb", incomingChatId, data: cbData });
        return;
      }

      if (cbData === "prompt:ghichu") {
        await answerCallbackQuery(env, cq.id, "Hãy gõ nội dung ghi chú!");
        await sendTelegramMessage(
          env,
          `📝 <b>[GHI CHÚ BÀN GIAO]</b>\n` +
            `<b>${escapeTgHtml(clickerName)}</b> hãy gõ nội dung dặn dò để trả lời tin nhắn này nhé!\n` +
            `<i>(Thêm <code>#ghim</code> vào cuối nếu muốn ghim lên đầu trang web)</i>`,
          incomingChatId,
          {
            reply_markup: {
              force_reply: true,
              input_field_placeholder: "VD: Sữa mẹ 70ml để ngăn mát...",
            },
          }
        );
        await saveTelegramWebhookDebug(env, { status: "replied_cb", incomingChatId, data: cbData });
        return;
      }

      if (cbData === "prompt:hoi") {
        await answerCallbackQuery(env, cq.id, "Hãy gõ câu hỏi cho AI!");
        await sendTelegramMessage(
          env,
          `🤖 <b>[HỎI TRỢ LÝ AI]</b>\n` +
            `<b>${escapeTgHtml(clickerName)}</b> hãy gõ câu hỏi về bé Luca để trả lời tin nhắn này nhé!\n` +
            `<i>(VD: Hôm nay bé bú đủ chưa? Mấy giờ nên cho bú cữ tới?)</i>`,
          incomingChatId,
          {
            reply_markup: {
              force_reply: true,
              input_field_placeholder: "Nhập câu hỏi về bé Luca...",
            },
          }
        );
        await saveTelegramWebhookDebug(env, { status: "replied_cb", incomingChatId, data: cbData });
        return;
      }

      const { kvRecord, handoverNotes } = await readSharedTelegramContext(env);

      // Các nút mở thông tin (gửi tin mới để không đè lên Menu đã ghim)
      if (cbData === "cmd:homnay" || cbData === "ref:homnay") {
        const text = buildTodaySummaryText(kvRecord);
        const kb = buildQuickFollowupKeyboard("ref:homnay");
        if (cbData.startsWith("ref:")) {
          const r = await editTelegramMessage(env, incomingChatId, messageId, text, kb);
          await answerCallbackQuery(env, cq.id, r?.notModified ? "Số liệu đã mới nhất!" : "Đã cập nhật!");
        } else {
          await answerCallbackQuery(env, cq.id);
          await sendTelegramMessage(env, text, incomingChatId, { reply_markup: kb });
        }
        await saveTelegramWebhookDebug(env, { status: "replied_cb", incomingChatId, data: cbData });
        return;
      }

      if (cbData === "cmd:dubao" || cbData === "ref:dubao") {
        const text = buildPredictionMessageText(kvRecord);
        const kb = buildQuickFollowupKeyboard("ref:dubao");
        if (cbData.startsWith("ref:")) {
          const r = await editTelegramMessage(env, incomingChatId, messageId, text, kb);
          await answerCallbackQuery(env, cq.id, r?.notModified ? "Dự đoán đã mới nhất!" : "Đã cập nhật!");
        } else {
          await answerCallbackQuery(env, cq.id);
          await sendTelegramMessage(env, text, incomingChatId, { reply_markup: kb });
        }
        await saveTelegramWebhookDebug(env, { status: "replied_cb", incomingChatId, data: cbData });
        return;
      }

      if (cbData === "cmd:vitamin" || cbData === "ref:vitamin") {
        const text = buildVitaminStatusText(kvRecord);
        const kb = buildQuickFollowupKeyboard("ref:vitamin");
        if (cbData.startsWith("ref:")) {
          const r = await editTelegramMessage(env, incomingChatId, messageId, text, kb);
          await answerCallbackQuery(env, cq.id, r?.notModified ? "Trạng thái đã mới nhất!" : "Đã cập nhật!");
        } else {
          await answerCallbackQuery(env, cq.id);
          await sendTelegramMessage(env, text, incomingChatId, { reply_markup: kb });
        }
        await saveTelegramWebhookDebug(env, { status: "replied_cb", incomingChatId, data: cbData });
        return;
      }

      if (cbData === "cmd:bangiao" || cbData === "ref:bangiao") {
        const view = buildHandoverListMessage(handoverNotes);
        if (cbData.startsWith("ref:")) {
          const r = await editTelegramMessage(env, incomingChatId, messageId, view.text, view.replyMarkup);
          await answerCallbackQuery(env, cq.id, r?.notModified ? "Danh sách đã mới nhất!" : "Đã làm mới!");
        } else {
          await answerCallbackQuery(env, cq.id);
          await sendTelegramMessage(env, view.text, incomingChatId, { reply_markup: view.replyMarkup });
        }
        await saveTelegramWebhookDebug(env, { status: "replied_cb", incomingChatId, data: cbData });
        return;
      }

      // Đánh dấu hoàn thành nhanh 1 ghi chú bàn giao ngay trong Telegram
      if (cbData.startsWith("nd:")) {
        const noteId = cbData.slice(3).trim();
        let found = false;
        const updated = handoverNotes.map((item) => {
          if (item.id !== noteId) return item;
          found = true;
          return {
            ...item,
            done: true,
            doneAt: new Date().toISOString(),
            pinned: false,
          };
        });
        if (!found || !env.LUCA_KV) {
          await answerCallbackQuery(env, cq.id, "Ghi chú này đã được xóa hoặc hoàn thành rồi.");
        } else {
          const sorted = sortHandoverNotes(updated);
          await env.LUCA_KV.put("luca_handover_notes_v1", JSON.stringify(sorted));
          const view = buildHandoverListMessage(sorted);
          await editTelegramMessage(env, incomingChatId, messageId, view.text, view.replyMarkup);
          await answerCallbackQuery(env, cq.id, "✅ Đã đánh dấu hoàn thành!");
        }
        await saveTelegramWebhookDebug(env, { status: "replied_cb", incomingChatId, data: cbData });
        return;
      }

      await answerCallbackQuery(env, cq.id, "Nút này không còn hiệu lực.");
    } catch (err) {
      await answerCallbackQuery(env, cq.id, "Có lỗi xảy ra, bạn thử lại nhé.");
      await saveTelegramWebhookDebug(env, {
        status: "handler_error",
        source: "callback_query",
        incomingChatId,
        data: cbData,
        error: err?.message || String(err),
      });
    }
    return;
  }

  // =========================================================================
  // B. XỬ LÝ TIN NHẮN VĂN BẢN & LỆNH "/" (message)
  // =========================================================================
  const msg = update?.message;
  if (!msg || !msg.text || !msg.chat?.id) {
    await saveTelegramWebhookDebug(env, {
      status: "ignored_update",
      updateKeys: Object.keys(update || {}),
      hasMessage: Boolean(msg),
      hasText: Boolean(msg?.text),
      chatId: msg?.chat?.id ? String(msg.chat.id) : null,
    });
    return;
  }

  const auth = isAllowedTelegramChat(env, msg.chat);
  const incomingChatId = auth.incomingChatId;
  const rawText = String(msg.text || "").trim();

  if (!auth.ok) {
    await saveTelegramWebhookDebug(env, {
      status: "chat_not_allowed",
      incomingChatId,
      incomingChatUsername: auth.incomingChatUsername,
      chatType: msg.chat.type || null,
      allowedChatIds: auth.allowedChatIds,
      text: rawText.slice(0, 80),
    });
    return;
  }

  if (!rawText) return;

  const senderName =
    [msg.from?.first_name, msg.from?.last_name].filter(Boolean).join(" ").trim() ||
    msg.from?.username ||
    "Gia đình";

  // Tách lệnh dạng /command hoặc /command@botname
  const cmdMatch = rawText.match(/^\/([a-zA-Z0-9_]+)(?:@[a-zA-Z0-9_]+)?(?:\s+([\s\S]*))?$/);
  const command = cmdMatch ? cmdMatch[1].toLowerCase() : null;
  const argText = cmdMatch ? String(cmdMatch[2] || "").trim() : "";

  try {
    // 1. Lệnh /menu, /start hoặc /help -> Gửi bảng nút bấm chọn nhanh
    if (command === "menu" || command === "start" || command === "help") {
      await sendTelegramMessage(
        env,
        `👶 <b>Bảng điều khiển Trợ lý Bé Luca</b>`,
        incomingChatId,
        { reply_markup: buildTelegramMainMenuKeyboard(env) }
      );
      await saveTelegramWebhookDebug(env, {
        status: "replied",
        incomingChatId,
        command,
        text: rawText.slice(0, 80),
      });
      return;
    }

    const { kvRecord, handoverNotes } = await readSharedTelegramContext(env);

    // Nếu người dùng trả lời trực tiếp tin nhắn prompt [GHI CHÚ BÀN GIAO] -> lưu thẳng ghi chú!
    const repliedText = String(msg.reply_to_message?.text || "");
    const isReplyToNotePrompt =
      !command &&
      Boolean(msg.reply_to_message?.from?.is_bot) &&
      repliedText.includes("[GHI CHÚ BÀN GIAO]");

    if (isReplyToNotePrompt) {
      await saveHandoverNoteFromTelegram(env, handoverNotes, senderName, rawText, incomingChatId);
      await saveTelegramWebhookDebug(env, {
        status: "replied",
        incomingChatId,
        command: "reply_ghichu",
        text: rawText.slice(0, 80),
      });
      return;
    }

    // 2. Lệnh /ghichu hoặc /note -> Lưu thẳng vào Bảng Bàn Giao Ca trên KV
    if (command === "ghichu" || command === "note") {
      if (!argText) {
        await sendTelegramMessage(
          env,
          `📝 <b>[GHI CHÚ BÀN GIAO]</b>\n` +
            `<b>${escapeTgHtml(senderName)}</b> hãy gõ nội dung dặn dò để trả lời tin nhắn này nhé!\n` +
            `<i>(Thêm <code>#ghim</code> vào cuối nếu muốn ghim lên đầu trang web)</i>`,
          incomingChatId,
          {
            reply_markup: {
              force_reply: true,
              input_field_placeholder: "VD: Sữa mẹ 70ml để ngăn mát...",
            },
          }
        );
        return;
      }

      await saveHandoverNoteFromTelegram(env, handoverNotes, senderName, argText, incomingChatId);
      await saveTelegramWebhookDebug(env, {
        status: "replied",
        incomingChatId,
        command,
        text: rawText.slice(0, 80),
      });
      return;
    }

    // 3. Lệnh /bangiao hoặc /notes -> Xem danh sách ghi chú đang mở (kèm nút Xong #)
    if (command === "bangiao" || command === "notes") {
      const view = buildHandoverListMessage(handoverNotes);
      await sendTelegramMessage(env, view.text, incomingChatId, {
        reply_markup: view.replyMarkup,
      });
      await saveTelegramWebhookDebug(env, {
        status: "replied",
        incomingChatId,
        command,
        text: rawText.slice(0, 80),
      });
      return;
    }

    // 4. Lệnh /vitamin -> Kiểm tra lịch uống Vitamin hôm nay
    if (command === "vitamin" || command === "thuoc") {
      await sendTelegramMessage(env, buildVitaminStatusText(kvRecord), incomingChatId, {
        reply_markup: buildQuickFollowupKeyboard("ref:vitamin"),
      });
      await saveTelegramWebhookDebug(env, {
        status: "replied",
        incomingChatId,
        command,
        text: rawText.slice(0, 80),
      });
      return;
    }

    // 5. Lệnh /dubao hoặc /next -> Dự đoán cữ bú & giấc ngủ tiếp theo
    if (command === "dubao" || command === "next") {
      await sendTelegramMessage(env, buildPredictionMessageText(kvRecord), incomingChatId, {
        reply_markup: buildQuickFollowupKeyboard("ref:dubao"),
      });
      await saveTelegramWebhookDebug(env, {
        status: "replied",
        incomingChatId,
        command,
        text: rawText.slice(0, 80),
      });
      return;
    }

    // 6. Lệnh /homnay hoặc /today -> Tóm tắt hôm nay + Vitamin + Dự đoán
    if (command === "homnay" || command === "today") {
      await sendTelegramMessage(env, buildTodaySummaryText(kvRecord), incomingChatId, {
        reply_markup: buildQuickFollowupKeyboard("ref:homnay"),
      });
      await saveTelegramWebhookDebug(env, {
        status: "replied",
        incomingChatId,
        command,
        text: rawText.slice(0, 80),
      });
      return;
    }

    // 7. Hỏi đáp tự nhiên với Gemini AI (/hoi hoặc reply bot hoặc chat riêng / nhắc Luca / ?)
    const isPrivateChat = msg.chat.type === "private";
    const isReplyToBot = Boolean(msg.reply_to_message?.from?.is_bot);
    const isExplicitAsk = command === "hoi" || command === "ask" || command === "luca";
    const isImplicitGroupQuestion =
      !command && (rawText.startsWith("?") || (/\bluca\b/i.test(rawText) && rawText.length >= 6));

    if (!isExplicitAsk && !isPrivateChat && !isReplyToBot && !isImplicitGroupQuestion) {
      await saveTelegramWebhookDebug(env, {
        status: "ignored_chat_message",
        incomingChatId,
        chatType: msg.chat.type,
        text: rawText.slice(0, 80),
      });
      return;
    }

    const questionText = (isExplicitAsk ? argText : rawText.replace(/^\?+\s*/, "")).trim();
    if (!questionText) {
      await sendTelegramMessage(
        env,
        `🤖 <b>[HỎI TRỢ LÝ AI]</b>\n` +
          `<b>${escapeTgHtml(senderName)}</b> hãy gõ câu hỏi về bé Luca để trả lời tin nhắn này nhé!`,
        incomingChatId,
        {
          reply_markup: {
            force_reply: true,
            input_field_placeholder: "Nhập câu hỏi về bé Luca...",
          },
        }
      );
      return;
    }

    const apiKey = String(env.GEMINI_API_KEY || "").trim();
    if (!apiKey) {
      await sendTelegramMessage(
        env,
        "⚠️ Chưa cấu hình GEMINI_API_KEY trên Cloudflare nên chưa thể trả lời câu hỏi AI.",
        incomingChatId
      );
      return;
    }

    await sendTelegramTyping(env, incomingChatId);

    const rawData = kvRecord?.data;
    const summaryPayload = rawData ? buildLucaSummaryForAI(rawData) : null;
    const livePred = rawData ? computeLucaLivePrediction(rawData, Date.now()) : null;
    const activeNotes = handoverNotes.filter((n) => !n.done).slice(0, 6);

    const systemInstruction =
      "Bạn là Trợ lý Gia Đình Bé Luca (bé trai sinh 24/11/2026) đang trả lời trực tiếp trên Telegram. " +
      "Hãy trả lời ngắn gọn, ấm áp, đi thẳng vào câu hỏi (tối đa 12–15 dòng để dễ đọc trên điện thoại khi đang bế bé). " +
      "Dùng tiếng Việt tự nhiên, in đậm (**...**) các mốc giờ và con số quan trọng. " +
      "Không chẩn đoán bệnh thay bác sĩ; nếu có dấu hiệu bất thường cần khám nhi, nhắc nhẹ nhàng.";

    const userPrompt =
      `Người hỏi: ${senderName}\n` +
      `Câu hỏi: ${questionText}\n\n` +
      `Dự đoán thời gian thực (giờ VN): ${JSON.stringify(livePred)}\n` +
      `Ghi chú bàn giao ca đang mở: ${JSON.stringify(activeNotes)}\n` +
      `Dữ liệu nhật ký embé của Luca: ${JSON.stringify(summaryPayload)}`;

    const modelName = String(env.GEMINI_MODEL || "gemini-3.5-flash-lite").trim();
    const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent?key=${encodeURIComponent(
      apiKey
    )}`;

    const geminiRes = await fetch(geminiUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: systemInstruction }] },
        contents: [{ role: "user", parts: [{ text: userPrompt }] }],
        generationConfig: { temperature: 0.4, maxOutputTokens: 1024 },
      }),
    });

    const geminiJson = await geminiRes.json();
    if (!geminiRes.ok) {
      throw new Error(geminiJson?.error?.message || `Gemini HTTP ${geminiRes.status}`);
    }

    const answerText =
      geminiJson?.candidates?.[0]?.content?.parts
        ?.map((p) => p.text || "")
        .join("")
        .trim() || "Mình chưa tìm được câu trả lời phù hợp, bạn thử hỏi rõ hơn nhé!";

    await sendTelegramMessage(
      env,
      `🤖 <b>Trợ lý Bé Luca:</b>\n\n${markdownToTelegramHtml(answerText)}`,
      incomingChatId,
      { reply_markup: buildQuickFollowupKeyboard(null) }
    );
    await saveTelegramWebhookDebug(env, {
      status: "replied_ai",
      incomingChatId,
      command: command || "chat",
      text: rawText.slice(0, 80),
    });
  } catch (err) {
    await saveTelegramWebhookDebug(env, {
      status: "handler_error",
      incomingChatId,
      command,
      text: rawText.slice(0, 80),
      error: err?.message || String(err),
    });
    try {
      await sendTelegramMessage(
        env,
        `⚠️ Lỗi xử lý lệnh: ${escapeTgHtml(err?.message || "Lỗi kết nối")}`,
        incomingChatId
      );
    } catch (e) {}
  }
}

async function runScheduledTelegramCheck(env, cronExpr, isManual = false) {
  const token = String(env.TELEGRAM_BOT_TOKEN || "").trim();
  const chatId = String(env.TELEGRAM_CHAT_ID || "").trim();
  if (!token || !chatId) {
    return { sent: false, reason: "Chưa cấu hình Telegram secrets." };
  }

  const settings = await readTelegramSettings(env);
  if (!settings.enabled && !isManual) {
    return { sent: false, reason: "Nhắc lịch tự động đang tắt." };
  }

  const VN_OFFSET_MS = 7 * 60 * 60 * 1000;
  const pad = (n) => String(n).padStart(2, "0");
  const nowMs = Date.now();
  const nowVn = new Date(nowMs + VN_OFFSET_MS);
  const todayKey = `${nowVn.getUTCFullYear()}-${pad(nowVn.getUTCMonth() + 1)}-${pad(nowVn.getUTCDate())}`;
  const todayVNLabel = `${pad(nowVn.getUTCDate())}/${pad(nowVn.getUTCMonth() + 1)}/${nowVn.getUTCFullYear()}`;
  const nowVnHour = nowVn.getUTCHours();

  const toVnDateKey = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  };
  const toVnTime = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  };
  const minsToHHMM = (mins) => `${pad(Math.floor(mins / 60))}:${pad(mins % 60)}`;

  // Đọc dữ liệu embé mới nhất & ghi chú bàn giao ca từ Cloudflare KV
  let kvRecord = null;
  let handoverNotes = [];
  if (env.LUCA_KV) {
    try {
      kvRecord = await env.LUCA_KV.get("embe_master_json", "json");
    } catch (e) {}
    try {
      const notesRaw = await env.LUCA_KV.get("luca_handover_notes_v1", "json");
      if (Array.isArray(notesRaw)) handoverNotes = notesRaw;
    } catch (e) {}
  }

  const rawData = kvRecord?.data || null;
  const activeActivities = Array.isArray(rawData?.activities)
    ? rawData.activities
        .filter((i) => i && i.data && !i.data.deletedAt && i.data.startAt)
        .map((i) => ({ id: i.id, ...i.data }))
    : [];

  const todayItems = activeActivities.filter((a) => toVnDateKey(a.startAt) === todayKey);
  const todayMeds = todayItems.filter((a) => a.type === "medication");
  const medSchedules = Array.isArray(rawData?.medicationSchedules)
    ? rawData.medicationSchedules
        .filter((m) => m.data && !m.data.deletedAt && m.data.enabled)
        .map((m) => ({ id: m.id, ...m.data }))
    : [];

  const isMedTakenToday = (sched) => {
    const sName = String(sched.name || "").trim().toLowerCase();
    return todayMeds.some((dm) => {
      if (sched.id && dm.payload?.scheduleId === sched.id) return true;
      const logName = String(dm.payload?.name || "").trim().toLowerCase();
      return logName && sName && (logName.includes(sName) || sName.includes(logName));
    });
  };

  // Xác định khung giờ chạy (09:00 sáng, 15:00 chiều, 21:00 tối)
  const isMorningSlot = cronExpr === "0 2 * * *" || (!cronExpr && nowVnHour < 12);
  const isAfternoonSlot = cronExpr === "0 8 * * *" || (!cronExpr && nowVnHour >= 12 && nowVnHour < 18);
  const isEveningSlot = cronExpr === "0 14 * * *" || isManual || (!cronExpr && nowVnHour >= 18);

  const lines = [];

  // 1) KHUNG GIỜ SÁNG (09:00 VN): Nhắc Vitamin sáng + Lịch tiêm + Wonder Weeks
  if (isMorningSlot) {
    if (settings.remindVitamins && medSchedules.length > 0) {
      const missedMorning = medSchedules.filter((m) => {
        const firstMin = m.timesMinutes?.[0] ?? 480;
        return firstMin < 720 && !isMedTakenToday(m);
      });
      if (missedMorning.length > 0) {
        const listStr = missedMorning
          .map((m) => `• <b>${escapeTgHtml(m.name)}</b> (lịch ${minsToHHMM(m.timesMinutes?.[0] ?? 480)})`)
          .join("\n");
        lines.push(`💊 <b>Nhắc Vitamin buổi sáng cho Luca:</b>\n${listStr}`);
      }
    }

    if (settings.remindMilestones) {
      const dobUtcMs = Date.UTC(2026, 10, 24);
      const todayUtcMidnight = Date.UTC(nowVn.getUTCFullYear(), nowVn.getUTCMonth(), nowVn.getUTCDate());
      const ageDays = Math.max(0, Math.floor((todayUtcMidnight - dobUtcMs) / 86400000));

      // Kiểm tra các mốc tiêm chủng quan trọng (báo trước 3 ngày, 1 ngày hoặc đúng ngày)
      const vaxMilestones = [
        { days: 42, label: "Đủ 6 tuần tuổi — Uống Rotavirus liều 1" },
        { days: 61, label: "Tròn 2 tháng tuổi — 6 trong 1 + Phế cầu + Não mô cầu B" },
        { days: 92, label: "Tròn 3 tháng tuổi — 6 trong 1 (mũi 2) + Phế cầu + Rota" },
        { days: 122, label: "Tròn 4 tháng tuổi — 6 trong 1 (mũi 3) + Phế cầu" },
        { days: 183, label: "Tròn 6 tháng tuổi — Cúm mùa mũi 1" },
        { days: 274, label: "Tròn 9 tháng tuổi — Sởi đơn + Viêm não Nhật Bản" },
        { days: 365, label: "Tròn 12 tháng tuổi — MMR + Thủy đậu + Phế cầu nhắc" },
      ];
      for (const vm of vaxMilestones) {
        const diff = vm.days - ageDays;
        if (diff === 3 || diff === 1 || diff === 0) {
          const whenText = diff === 0 ? "Hôm nay" : `Còn ${diff} ngày nữa`;
          lines.push(`💉 <b>Nhắc lịch tiêm chủng (${whenText}):</b>\n• ${vm.label}`);
        }
      }

      // Kiểm tra mốc Wonder Weeks sắp bắt đầu (báo trước 2 ngày hoặc ngày đầu)
      const leapStarts = [
        { num: 1, day: Math.round(4.5 * 7), name: "Thế giới của các giác quan" },
        { num: 2, day: Math.round(7.5 * 7), name: "Thế giới của các khuôn mẫu" },
        { num: 3, day: Math.round(11.5 * 7), name: "Những chuyển đổi mượt mà" },
        { num: 4, day: Math.round(14.5 * 7), name: "Thế giới của các sự kiện" },
        { num: 5, day: Math.round(22.5 * 7), name: "Thế giới của các mối quan hệ" },
      ];
      for (const lp of leapStarts) {
        const diff = lp.day - ageDays;
        if (diff === 2 || diff === 0) {
          const whenText = diff === 0 ? "Bắt đầu hôm nay" : "Bắt đầu sau 2 ngày nữa";
          lines.push(`⛈️ <b>Wonder Weeks — Leap ${lp.num} (${whenText}):</b>\n• ${lp.name}. Cả nhà chuẩn bị tinh thần dỗ bé bám mẹ hơn nhé!`);
        }
      }
    }
  }

  // 2) KHUNG GIỜ CHIỀU (15:00 VN): Nhắc Vitamin chiều hoặc các cữ chưa uống trong ngày
  if (isAfternoonSlot && settings.remindVitamins && medSchedules.length > 0) {
    const missedToday = medSchedules.filter((m) => {
      const firstMin = m.timesMinutes?.[0] ?? 840;
      return firstMin <= 930 && !isMedTakenToday(m);
    });
    if (missedToday.length > 0) {
      const listStr = missedToday
        .map((m) => `• <b>${escapeTgHtml(m.name)}</b> (lịch ${minsToHHMM(m.timesMinutes?.[0] ?? 840)})`)
        .join("\n");
      lines.push(`🔔 <b>Nhắc bổ sung Vitamin chiều (${todayVNLabel}):</b>\n${listStr}`);
    }
  }

  // 3) KHUNG GIỜ TỐI (21:00 VN) HOẶC GỬI THỦ CÔNG: Tổng kết ngày & Bàn giao ca
  if (isEveningSlot && (settings.eveningSummary || isManual)) {
    let totalMl = 0, bottleCount = 0, nursingMins = 0, sleepMins = 0, sleepCount = 0;
    let wetCount = 0, dirtyCount = 0;

    for (const a of todayItems) {
      if (a.type === "bottle") {
        totalMl += Number(a.payload?.amountMl || 0);
        bottleCount++;
      } else if (a.type === "nursing") {
        nursingMins += Math.round(
          (Number(a.payload?.leftSeconds || 0) + Number(a.payload?.rightSeconds || 0)) / 60
        );
      } else if (a.type === "sleep") {
        sleepCount++;
        if (a.endAt && a.endAt > a.startAt) {
          sleepMins += Math.round((a.endAt - a.startAt) / 60000);
        }
      } else if (a.type === "diaper") {
        if (a.payload?.wet) wetCount++;
        if (a.payload?.dirty) dirtyCount++;
      }
    }

    const sH = Math.floor(sleepMins / 60);
    const sM = sleepMins % 60;
    const medStatusLines = medSchedules.map((m) => {
      const ok = isMedTakenToday(m);
      return `${ok ? "✅" : "⚠️"} ${escapeTgHtml(m.name)}`;
    });

    const syncNote = kvRecord?.uploadedAt
      ? `<i>(Đồng bộ embé lúc ${toVnTime(new Date(kvRecord.uploadedAt).getTime())})</i>`
      : `<i>(Chưa có đồng bộ mới hôm nay)</i>`;

    let summaryBlock =
      `🌙 <b>Tổng kết nhật ký bé Luca — ${todayVNLabel}</b>\n${syncNote}\n\n` +
      `🍼 <b>Sữa bú:</b> ${totalMl} ml (${bottleCount} cữ bình${nursingMins > 0 ? `, ${nursingMins}p ti mẹ` : ""})\n` +
      `😴 <b>Giấc ngủ:</b> ${sH}g ${pad(sM)}p (${sleepCount} giấc)\n` +
      `🧷 <b>Thay tã:</b> ${wetCount} tã ướt • ${dirtyCount} tã bẩn`;

    if (medStatusLines.length > 0) {
      summaryBlock += `\n💊 <b>Vitamin:</b> ${medStatusLines.join(" | ")}`;
    }

    const activeNotes = handoverNotes.filter((n) => !n.done).slice(0, 4);
    if (activeNotes.length > 0) {
      const notesText = activeNotes
        .map((n) => `• ${n.pinned ? "📌 " : ""}${escapeTgHtml(n.author)}: ${escapeTgHtml(n.content)}`)
        .join("\n");
      summaryBlock += `\n\n📋 <b>Ghi chú bàn giao ca đang mở:</b>\n${notesText}`;
    }

    lines.push(summaryBlock);
  }

  if (lines.length === 0) {
    return { sent: false, reason: "Bé đã hoàn thành đủ lịch, không có nhắc nhở cần gửi." };
  }

  const finalMessage =
    isEveningSlot && (settings.eveningSummary || isManual)
      ? lines.join("\n\n")
      : `👶 <b>Nhắc lịch chăm sóc bé Luca (${todayVNLabel})</b>\n\n` +
        lines.join("\n\n") +
        `\n\n<i>💡 Mở Thư viện Luca để xem chi tiết hoặc đồng bộ embé mới nhất.</i>`;

  await sendTelegramMessage(env, finalMessage);

  if (env.LUCA_KV) {
    try {
      await env.LUCA_KV.put(
        "luca_telegram_last_log_v1",
        JSON.stringify({
          sentAt: new Date().toISOString(),
          slot: isEveningSlot ? "evening" : isAfternoonSlot ? "afternoon" : "morning",
          manual: isManual,
        })
      );
    } catch (e) {}
  }

  return { sent: true };
}

// Hàm tổng hợp dữ liệu embé theo múi giờ Việt Nam (GMT+7) để gửi Gemini phân tích chuẩn xác
function buildLucaSummaryForAI(raw) {
  const VN_OFFSET_MS = 7 * 60 * 60 * 1000;
  const pad = (n) => String(n).padStart(2, "0");

  const toVnDateKey = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  };

  const toVnTime = (ms) => {
    const d = new Date(ms + VN_OFFSET_MS);
    return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  };

  const getVnHour = (ms) => new Date(ms + VN_OFFSET_MS).getUTCHours();

  const active = (raw.activities || [])
    .filter((item) => item && item.data && !item.data.deletedAt && item.data.startAt)
    .map((item) => item.data)
    .sort((a, b) => b.startAt - a.startAt);

  // Tính tuổi của Luca từ 24/11/2026
  const dobMs = Date.UTC(2026, 10, 24);
  const latestMs = active[0]?.startAt || Date.now();
  const ageDays = Math.max(0, Math.floor((latestMs - dobMs) / 86400000));
  const ageWeeks = Math.floor(ageDays / 7);

  // Chỉ số phát triển & cột mốc
  let latestWeightKg = null;
  let latestHeightCm = null;
  const milestones = [];

  for (const a of active) {
    if (a.type === "weight" && a.payload?.valueGrams && !latestWeightKg) {
      latestWeightKg = +(a.payload.valueGrams / 1000).toFixed(2);
    }
    if (a.type === "height" && a.payload?.valueMm && !latestHeightCm) {
      latestHeightCm = +(a.payload.valueMm / 10).toFixed(1);
    }
    if (a.type === "vaccination" || a.type === "milestone") {
      milestones.push({
        type: a.type,
        title: a.payload?.title || a.type,
        date: toVnDateKey(a.startAt),
      });
    }
  }

  // Gom thống kê từng ngày (14 ngày gần nhất)
  const byDate = {};
  for (const a of active) {
    const dk = toVnDateKey(a.startAt);
    if (!byDate[dk]) byDate[dk] = [];
    byDate[dk].push(a);
  }

  const recentDates = Object.keys(byDate).sort((a, b) => b.localeCompare(a)).slice(0, 14);
  const dailyStats = recentDates.map((dk) => {
    const items = byDate[dk].slice().sort((a, b) => a.startAt - b.startAt);
    let totalMl = 0;
    let breastMilkMl = 0;
    let formulaMl = 0;
    let mixedMl = 0;
    let bottleCount = 0;
    let nursingMinutes = 0;
    let totalSleepMins = 0;
    let daySleepMins = 0; // 06:00 - 18:59
    let nightSleepMins = 0; // 19:00 - 05:59
    let sleepCount = 0;
    let wetDiapers = 0;
    let dirtyDiapers = 0;
    const notes = [];
    const bottleTimes = [];

    for (const a of items) {
      if (a.note) notes.push(`${toVnTime(a.startAt)} (${a.type}): ${a.note}`);

      if (a.type === "bottle") {
        const ml = Number(a.payload?.amountMl || 0);
        totalMl += ml;
        bottleCount++;
        bottleTimes.push(a.startAt);
        const c = a.payload?.contents;
        if (c === "breastMilk") breastMilkMl += ml;
        else if (c === "mixed") mixedMl += ml;
        else formulaMl += ml;
      } else if (a.type === "nursing") {
        const secs = Number(a.payload?.leftSeconds || 0) + Number(a.payload?.rightSeconds || 0);
        nursingMinutes += Math.round(secs / 60);
      } else if (a.type === "sleep" && a.endAt && a.endAt > a.startAt) {
        sleepCount++;
        const mins = Math.round((a.endAt - a.startAt) / 60000);
        totalSleepMins += mins;
        const startHour = getVnHour(a.startAt);
        if (startHour >= 6 && startHour < 19) daySleepMins += mins;
        else nightSleepMins += mins;
      } else if (a.type === "diaper") {
        if (a.payload?.wet) wetDiapers++;
        if (a.payload?.dirty) dirtyDiapers++;
      }
    }

    let avgFeedIntervalMins = null;
    if (bottleTimes.length >= 2) {
      let sumDiff = 0;
      for (let i = 1; i < bottleTimes.length; i++) {
        sumDiff += (bottleTimes[i] - bottleTimes[i - 1]) / 60000;
      }
      avgFeedIntervalMins = Math.round(sumDiff / (bottleTimes.length - 1));
    }

    return {
      date: dk,
      totalMilkMl: totalMl,
      milkBreakdown: { breastMilkMl, formulaMl, mixedMl },
      bottleCount,
      avgFeedIntervalMins,
      nursingMinutes,
      totalSleepHours: +(totalSleepMins / 60).toFixed(1),
      daySleepHours: +(daySleepMins / 60).toFixed(1),
      nightSleepHours: +(nightSleepMins / 60).toFixed(1),
      sleepSessions: sleepCount,
      diapers: { wet: wetDiapers, dirty: dirtyDiapers },
      notes,
    };
  });

  // Chi tiết 2 ngày gần nhất để AI thấy khung giờ ăn/ngủ cụ thể
  const latestTwoDaysLogs = recentDates.slice(0, 2).map((dk) => ({
    date: dk,
    events: byDate[dk]
      .slice()
      .sort((a, b) => a.startAt - b.startAt)
      .map((a) => {
        const base = { time: toVnTime(a.startAt), type: a.type };
        if (a.type === "bottle") {
          base.amountMl = a.payload?.amountMl;
          base.contents = a.payload?.contents;
        } else if (a.type === "sleep") {
          base.endTime = a.endAt ? toVnTime(a.endAt) : "ongoing";
          if (a.endAt) base.durationMins = Math.round((a.endAt - a.startAt) / 60000);
        } else if (a.type === "nursing") {
          base.minutes = Math.round(
            (Number(a.payload?.leftSeconds || 0) + Number(a.payload?.rightSeconds || 0)) / 60
          );
        } else if (a.type === "diaper") {
          base.wet = Boolean(a.payload?.wet);
          base.dirty = Boolean(a.payload?.dirty);
          if (a.payload?.color) base.color = a.payload.color;
        } else if (a.type === "medication") {
          base.name = a.payload?.name;
        }
        if (a.note) base.note = a.note;
        return base;
      }),
  }));

  return {
    baby: {
      name: "Luca",
      birthDate: "2026-11-24",
      ageDays,
      ageWeeks,
      latestWeightKg,
      latestHeightCm,
      milestones,
    },
    dailyStatsLast14Days: dailyStats,
    latestTwoDaysLogs,
  };
}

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
