const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

async function hashPin(phone, pin) {
  const data = new TextEncoder().encode(`${phone}:${pin}:raphael-v1`);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders,
    },
  });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders,
      });
    }

    if (request.method !== "POST") {
      return jsonResponse({ ok: false, message: "Método no permitido" }, 405);
    }

    const url = new URL(request.url);
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, message: "JSON inválido" }, 400);
    }

    const phone = String(body.phone || "").replace(/\D/g, "");
    const pin = String(body.pin || "").trim();

    if (!phone || phone.length < 10) {
      return jsonResponse({ ok: false, message: "Número inválido" }, 400);
    }

    // 1. Consultar si el número ya tiene PIN registrado
    if (url.pathname === "/pin/status") {
      const row = await env.DB.prepare(
        "SELECT phone FROM subbot_pins WHERE phone = ?"
      ).bind(phone).first();

      return jsonResponse({ ok: true, hasPin: Boolean(row) });
    }

    // Validar formato de 4 dígitos para set y verify
    if (!/^\d{4}$/.test(pin)) {
      return jsonResponse({ ok: false, message: "El PIN debe ser de 4 dígitos" }, 400);
    }

    // Comprobar PIN maestro (guardado como Secret en Cloudflare)
    const isMaster = Boolean(env.MASTER_PIN && pin === env.MASTER_PIN);

    // 2. Crear PIN por primera vez
    if (url.pathname === "/pin/set") {
      if (isMaster) {
        return jsonResponse({ ok: true, isMaster: true });
      }

      const existing = await env.DB.prepare(
        "SELECT phone FROM subbot_pins WHERE phone = ?"
      ).bind(phone).first();

      if (existing) {
        return jsonResponse({ ok: false, message: "Este número ya tiene un PIN configurado" }, 409);
      }

      const pinHash = await hashPin(phone, pin);
      await env.DB.prepare(
        "INSERT INTO subbot_pins (phone, pin_hash) VALUES (?, ?)"
      ).bind(phone, pinHash).run();

      return jsonResponse({ ok: true, isMaster: false });
    }

    // 3. Verificar PIN existente
    if (url.pathname === "/pin/verify") {
      if (isMaster) {
        return jsonResponse({ ok: true, isMaster: true });
      }

      const row = await env.DB.prepare(
        "SELECT pin_hash FROM subbot_pins WHERE phone = ?"
      ).bind(phone).first();

      if (!row) {
        return jsonResponse({ ok: false, message: "Este número aún no tiene PIN" }, 404);
      }

      const pinHash = await hashPin(phone, pin);
      if (pinHash !== row.pin_hash) {
        return jsonResponse({ ok: false, message: "PIN incorrecto" }, 401);
      }

      return jsonResponse({ ok: true, isMaster: false });
    }

    return jsonResponse({ ok: false, message: "Ruta no encontrada" }, 404);
  },
};
