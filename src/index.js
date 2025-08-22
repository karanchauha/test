// server.js
// import "dotenv/config"; // auto-loads .env variables into process.env
import dotenv from "dotenv";
import express from "express";
import crypto from "crypto";
// import fetch from "node-fetch";

dotenv.config();

const app = express();
app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = buf;
    },
  })
);

const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const APP_SECRET = process.env.APP_SECRET; // from app dashboard

app.get("/", (req, res) => {
  res.send("Hello World");
});

// 1) Verification (GET)
app.get("/webhook", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];
  if (mode === "subscribe" && token === VERIFY_TOKEN)
    return res.status(200).send(challenge);
  return res.sendStatus(403);
});

// 2) Signature check helper
function verifyMetaSignature(req) {
  const signature = req.get("X-Hub-Signature-256") || "";
  const expected =
    "sha256=" +
    crypto.createHmac("sha256", APP_SECRET).update(req.rawBody).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
}

// 3) Events (POST)
app.post("/webhook", (req, res) => {
  if (!verifyMetaSignature(req)) return res.sendStatus(403);
  const data = req.body;
  // Handle messages
  const entry = data.entry?.[0];
  const changes = entry?.changes?.[0];
  const msg = changes?.value?.messages?.[0];
  if (msg) {
    const from = msg.from; // user phone
    const text = msg.text?.body; // user message
    console.log("Got message:", from, text);
    // TODO: reply using sendMessage() below
  }
  res.sendStatus(200);
});

// Send a reply helper
import fetch from "node-fetch";
const WHATSAPP_TOKEN = process.env.WHATSAPP_TOKEN;
const PHONE_NUMBER_ID = process.env.PHONE_NUMBER_ID;

async function sendMessage(to, body) {
  const url = `https://graph.facebook.com/v21.0/${PHONE_NUMBER_ID}/messages`;
  const r = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${WHATSAPP_TOKEN}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      messaging_product: "whatsapp",
      to,
      type: "text",
      text: { body },
    }),
  });
  if (!r.ok) console.error(await r.text());
}

app.listen(3000, () => console.log("Webhook running on :3000"));
