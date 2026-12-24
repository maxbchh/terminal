import "jsr:@supabase/functions-js/edge-runtime.d.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info, x-terminal-admin",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
};

function reply(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: corsHeaders });
}

async function db(path: string, init: RequestInit = {}) {
  const response = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    ...init,
    headers: {
      "apikey": SERVICE_KEY,
      "Authorization": `Bearer ${SERVICE_KEY}`,
      "Content-Type": "application/json",
      "Accept": "application/json",
      ...(init.headers || {}),
    },
  });
  const raw = await response.text();
  if (!response.ok) throw new Error(`Database request failed (${response.status}): ${raw.slice(0, 500)}`);
  return raw ? JSON.parse(raw) : null;
}

async function sha256(value: string) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function requireAdmin(req: Request) {
  const supplied = req.headers.get("x-terminal-admin") || "";
  if (supplied.length < 24) return false;
  const rows = await db("terminal_settings?setting_key=eq.admin_token_sha256&select=value&limit=1");
  const expected = rows?.[0]?.value?.sha256;
  if (typeof expected !== "string") return false;
  const actual = await sha256(supplied);
  return actual === expected;
}

async function loadSnapshot(includePrivate: boolean) {
  const [sections, trains, tickets] = await Promise.all([
    db("terminal_sections?select=id,title,active,payload&order=id.asc"),
    db("terminal_trains?select=id,section_id,train_number,payload&order=train_number.asc"),
    db("terminal_tickets?select=ticket_number,train_number,departure_date,car_number,seat_number,seats_list,status,payload&order=created_at.asc"),
  ]);

  const result: Record<string, any> = { sections: {} };
  for (const section of sections || []) {
    result.sections[section.id] = {
      title: section.title,
      active: section.active,
      trains: [],
    };
  }
  for (const train of trains || []) {
    if (!result.sections[train.section_id]) {
      result.sections[train.section_id] = { title: train.section_id, active: false, trains: [] };
    }
    result.sections[train.section_id].trains.push(train.payload);
  }

  const safeTickets = (tickets || [])
    .filter((ticket: any) => ticket.status === "issued")
    .map((ticket: any) => {
      const p = ticket.payload || {};
      if (includePrivate) return { ...p, ticket_number: ticket.ticket_number };
      return {
        ticket_number: ticket.ticket_number,
        train_number: ticket.train_number,
        train_name: p.train_name || "",
        departure_date: ticket.departure_date,
        car_number: ticket.car_number,
        seat_number: ticket.seat_number,
        seats_list: ticket.seats_list || p.seats_list || [],
        origin_index: Number(p.origin_index ?? 0),
        dest_index: Number(p.dest_index ?? 0),
        seat_line: p.seat_line || "",
        price_byn: p.price_byn ?? null,
      };
    });

  return { db: result, tickets: safeTickets };
}

async function saveCatalog(input: any) {
  const sections = input?.sections;
  if (!sections || typeof sections !== "object" || Array.isArray(sections)) {
    throw new Error("Invalid database format: sections are missing");
  }

  const sectionRows: any[] = [];
  const trainRows: any[] = [];
  for (const [sectionId, section] of Object.entries<any>(sections)) {
    const title = String(section?.title || sectionId);
    sectionRows.push({
      id: sectionId,
      title,
      active: !!section?.active,
      payload: { title, active: !!section?.active },
    });
    for (const train of (Array.isArray(section?.trains) ? section.trains : [])) {
      if (!train?.number) continue;
      trainRows.push({
        id: `${sectionId}:${String(train.number)}`,
        section_id: sectionId,
        train_number: String(train.number),
        payload: train,
      });
    }
  }

  await db("terminal_sections?on_conflict=id", {
    method: "POST",
    headers: { "Prefer": "resolution=merge-duplicates,return=minimal" },
    body: JSON.stringify(sectionRows),
  });

  if (trainRows.length) {
    await db("terminal_trains?on_conflict=id", {
      method: "POST",
      headers: { "Prefer": "resolution=merge-duplicates,return=minimal" },
      body: JSON.stringify(trainRows),
    });
  }

  const existing = await db("terminal_trains?select=id,section_id");
  const wanted = new Set(trainRows.map((row) => row.id));
  const includedSections = new Set(sectionRows.map((row) => row.id));
  const missing = (existing || [])
    .filter((row: any) => includedSections.has(row.section_id) && !wanted.has(row.id))
    .map((row: any) => row.id);
  for (let i = 0; i < missing.length; i += 40) {
    const chunk = missing.slice(i, i + 40);
    if (!chunk.length) continue;
    const filter = new URLSearchParams({
      id: `in.(${chunk.map((id: string) => JSON.stringify(id)).join(",")})`,
    });
    await db(`terminal_trains?${filter.toString()}`, { method: "DELETE" });
  }

  return { ok: true, sections: sectionRows.length, trains: trainRows.length };
}


async function updateConductorTicket(input: any) {
  const ticketNumber = String(input?.ticket_number || "").trim();
  const nextStatus = String(input?.next_status || "");
  const station = String(input?.station || "").trim();
  if (!ticketNumber || !station || !["boarded", "alighted"].includes(nextStatus)) {
    throw new Error("Некорректные данные отметки проводника");
  }

  const rows = await db(`terminal_tickets?ticket_number=eq.${encodeURIComponent(ticketNumber)}&status=eq.issued&select=ticket_number,train_number,payload&limit=1`);
  const row = rows?.[0];
  if (!row) throw new Error("Действующий билет не найден");

  const trainRows = await db(`terminal_trains?train_number=eq.${encodeURIComponent(String(row.train_number))}&select=payload&limit=1`);
  const stops = trainRows?.[0]?.payload?.stops || [];
  const stationIndex = stops.findIndex((s: any) => String(s.station) === station);
  if (stationIndex < 0) throw new Error("Станция не входит в маршрут этого поезда");

  const payload = { ...(row.payload || {}) };
  const originIndex = Number(payload.origin_index ?? 0);
  const destIndex = Number(payload.dest_index ?? Math.max(0, stops.length - 1));
  const now = new Date().toISOString();

  if (nextStatus === "boarded") {
    if (payload.boarding_status === "boarded") throw new Error("Пассажир уже отмечен как севший");
    if (payload.boarding_status === "alighted") throw new Error("Пассажир уже отмечен как вышедший");
    if (stationIndex < originIndex || stationIndex >= destIndex) {
      throw new Error("Станция посадки не входит в участок билета");
    }
    payload.boarding_status = "boarded";
    payload.boarding_station = station;
    payload.boarded_at = now;
  } else {
    if (payload.boarding_status !== "boarded") throw new Error("Сначала отметь посадку пассажира");
    if (stationIndex <= originIndex || stationIndex > destIndex) {
      throw new Error("Станция высадки не входит в участок билета");
    }
    payload.boarding_status = "alighted";
    payload.alighting_station = station;
    payload.alighted_at = now;
  }

  await db(`terminal_tickets?ticket_number=eq.${encodeURIComponent(ticketNumber)}&status=eq.issued`, {
    method: "PATCH",
    headers: { "Prefer": "return=minimal" },
    body: JSON.stringify({ payload }),
  });
  await db("terminal_audit", {
    method: "POST",
    headers: { "Prefer": "return=minimal" },
    body: JSON.stringify({
      action: "conductor_" + nextStatus,
      actor: "web-conductor",
      record_type: "ticket",
      record_id: ticketNumber,
      details: { train_number: row.train_number, station, station_index: stationIndex },
    }),
  });
  return { ok: true, ticket: { ...payload, ticket_number: ticketNumber } };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (!SUPABASE_URL || !SERVICE_KEY) return reply({ error: "Server configuration is incomplete" }, 500);

  try {
    const url = new URL(req.url);
    let body: any = {};
    if (req.method === "POST") body = await req.json();
    const action = url.searchParams.get("action") || body.action || "";

    if (action === "bootstrap" && req.method === "GET") {
      return reply(await loadSnapshot(false));
    }

    if (action === "issue_ticket" && req.method === "POST") {
      const payload = body.record || body.payload || {};
      if (payload.source === "terminal" && !(await requireAdmin(req))) {
        return reply({ error: "Admin key is missing or invalid" }, 401);
      }
      const ticket = await db("rpc/terminal_issue_ticket", {
        method: "POST",
        body: JSON.stringify({ p_payload: payload }),
      });
      return reply({ ok: true, ticket });
    }

    if (action === "admin_snapshot" && req.method === "POST") {
      if (!(await requireAdmin(req))) return reply({ error: "Admin key is missing or invalid" }, 401);
      return reply(await loadSnapshot(true));
    }


    if (action === "conductor_update" && req.method === "POST") {
      if (!(await requireAdmin(req))) return reply({ error: "Admin key is missing or invalid" }, 401);
      return reply(await updateConductorTicket(body));
    }

    if (action === "save_catalog" && req.method === "POST") {
      if (!(await requireAdmin(req))) return reply({ error: "Admin key is missing or invalid" }, 401);
      return reply(await saveCatalog(body.db));
    }

    return reply({ error: "Unknown action" }, 404);
  } catch (error) {
    return reply({ error: error instanceof Error ? error.message : "Unexpected server error" }, 400);
  }
});
