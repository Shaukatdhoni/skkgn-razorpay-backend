
const admin = require("firebase-admin");
const crypto = require("crypto");

const ALLOWED_ORIGINS = [
  "https://skkgnteam.in",
  "https://www.skkgnteam.in"
];
 
function initializeFirebase() {
  if (!admin.apps.length) {
    const serviceAccountText = process.env.FIREBASE_SERVICE_ACCOUNT;

    if (!serviceAccountText) {
      throw new Error("Firebase service account is missing");
    }

    admin.initializeApp({
      credential: admin.credential.cert(
        JSON.parse(serviceAccountText)
      )
    });
  }

  return admin;
}

module.exports = async (req, res) => {
  const origin = req.headers.origin;

  if (origin && !ALLOWED_ORIGINS.includes(origin)) {
    return res.status(403).json({ error: "Origin not allowed" });
  }

  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }

  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const firebase = initializeFirebase();

    const { fcmToken, enabled } = req.body || {};

    if (
      typeof fcmToken !== "string" ||
      !fcmToken.trim() ||
      fcmToken.length > 4096 ||
      typeof enabled !== "boolean"
    ) {
      return res.status(400).json({
        error: "Valid FCM token and subscription status are required"
      });
    }

    const token = fcmToken.trim();

    const tokenId = crypto
      .createHash("sha256")
      .update(token)
      .digest("hex"); 

    const db = firebase.firestore();

    await db.collection("promotionalSubscribers")
      .doc(tokenId)
      .set({
        fcmToken: token,
        enabled,
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        ...(enabled
          ? { subscribedAt: admin.firestore.FieldValue.serverTimestamp() }
          : { unsubscribedAt: admin.firestore.FieldValue.serverTimestamp() })
      }, { merge: true });

    return res.status(200).json({
      ok: true,
      enabled,
      message: enabled
        ? "Promotional notifications enabled"
        : "Promotional notifications disabled"
    });

  } catch (error) {
    console.error("Promotional registration error:", error);

    return res.status(500).json({
      error: "Could not update promotional subscription"
    });
  }
};
