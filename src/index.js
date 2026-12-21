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

      const hasTelegramSecrets = Boolean(
        String(env.TELEGRAM_BOT_TOKEN || "").trim() &&
          String(env.TELEGRAM_CHAT_ID || "").trim()
      );

      if (request.method === "GET") {
        const settings = await readTelegramSettings(env);
        let lastLog = null;
        if (env.LUCA_KV) {
          try {
            lastLog = await env.LUCA_KV.get("luca_telegram_last_log_v1", "json");
          } catch (e) {}
        }
        return new Response(
          JSON.stringify({
            ok: true,
            configured: hasTelegramSecrets,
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
                error:
                  "Chưa cấu hình TELEGRAM_BOT_TOKEN và TELEGRAM_CHAT_ID trong Runtime Secrets của Cloudflare.",
              }),
              { status: 500, headers: jsonHeaders }
            );
          }

          if (action === "test") {
            const msg =
              `🍼 <b>Kết nối Thư Viện Bé Luca thành công!</b>\n\n` +
              `Hệ thống sẽ tự động nhắc lịch vào các khung giờ:\n` +
              `• <b>09:00 sáng:</b> Kiểm tra Vitamin sáng, lịch tiêm &amp; Wonder Weeks\n` +
              `• <b>15:00 chiều:</b> Nhắc Vitamin chiều nếu chưa ghi nhận\n` +
              `• <b>21:00 tối:</b> Bản tin tổng kết ngày &amp; Ghi chú bàn giao ca`;
            await sendTelegramMessage(env, msg);
            return new Response(
              JSON.stringify({ ok: true, message: "Đã gửi tin nhắn thử tới Telegram!" }),
              { status: 200, headers: jsonHeaders }
            );
          }

          if (action === "send_daily_now") {
            const result = await runScheduledTelegramCheck(env, "0 14 * * *", true);
            return new Response(
              JSON.stringify({
                ok: true,
                sent: result.sent,
                message: result.sent
                  ? "Đã gửi bản tin tổng kết hôm nay qua Telegram!"
                  : result.reason || "Không có nội dung cần gửi lúc này.",
              }),
              { status: 200, headers: jsonHeaders }
            );
          }

          return new Response(
            JSON.stringify({ ok: false, error: "Hành động không hợp lệ." }),
            { status: 400, headers: jsonHeaders }
          );
        } catch (err) {
          return new Response(
            JSON.stringify({
              ok: false,
              error: "Lỗi Telegram: " + (err?.message || "Unknown"),
            }),
            { status: 500, headers: jsonHeaders }
          );
        }
      }
    }

    // 10. Trả về các file tĩnh bình thường trong public/
    return env.ASSETS.fetch(request);
  },

  // ===========================================================================
  // CLOUDFLARE CRON TRIGGER: TỰ ĐỘNG QUÉT KV & NHẮC LỊCH QUA TELEGRAM
  // ===========================================================================
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runScheduledTelegramCheck(env, event.cron, false));
  },
};

// =============================================================================
// TELEGRAM BOT & AUTOMATED REMINDER ENGINE (GMT+7 VIETNAM TIME)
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

async function sendTelegramMessage(env, htmlText) {
  const token = String(env.TELEGRAM_BOT_TOKEN || "").trim();
  const chatId = String(env.TELEGRAM_CHAT_ID || "").trim();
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
    }),
  });

  const data = await res.json();
  if (!res.ok || !data?.ok) {
    throw new Error(data?.description || `Telegram HTTP ${res.status}`);
  }
  return data;
}

function escapeTgHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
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
