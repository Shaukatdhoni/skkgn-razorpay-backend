
const admin = require("firebase-admin");

const ADMIN_UID = "eIMazPmv4NNrAHeOeF8qLm4I4fr1";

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
      credential: admin.credential.cert(JSON.parse(serviceAccountText))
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
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization"
  );

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const firebase = initializeFirebase();

    // Verify admin login
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : "";

    if (!idToken) {
      return res.status(401).json({
        error: "Admin authentication required"
      });
    }

    const decodedToken = await firebase.auth().verifyIdToken(idToken);

    if (decodedToken.uid !== ADMIN_UID) {
      return res.status(403).json({ error: "Access denied" });
    }

    // Validate notification details
    const { title, message, url } = req.body || {};

    const cleanTitle = String(title || "").trim();
    const cleanMessage = String(message || "").trim();

    if (
      !cleanTitle ||
      !cleanMessage ||
      cleanTitle.length > 100 ||
      cleanMessage.length > 300
    ) {
      return res.status(400).json({
        error: "Invalid notification title or message"
      });
    }

    let targetUrl = "https://www.skkgnteam.in/";

    if (url) {
      const parsedUrl = new URL(String(url));

      if (
        parsedUrl.protocol !== "https:" ||
        !["skkgnteam.in", "www.skkgnteam.in"].includes(parsedUrl.hostname)
      ) {
        return res.status(400).json({
          error: "Invalid notification URL"
        });
      }

      targetUrl = parsedUrl.href;
    }

    // Get only opted-in promotional subscribers
    const db = firebase.firestore();

    const snapshot = await db
      .collection("promotionalSubscribers")
      .where("enabled", "==", true)
      .get();

    const subscribers = snapshot.docs
      .map(doc => ({
        ref: doc.ref,
        token: doc.data().fcmToken
      }))
      .filter(item =>
        typeof item.token === "string" && item.token.trim()
      );

    if (!subscribers.length) {
      return res.status(200).json({
        ok: true,
        message: "No active promotional subscribers",
        total: 0,
        success: 0,
        failed: 0
      });
    }

    let success = 0;
    let failed = 0;
    const invalidRefs = [];

    // FCM multicast limit: 500 tokens per batch
    for (let i = 0; i < subscribers.length; i += 500) {
      const batch = subscribers.slice(i, i + 500);

      const result = await firebase.messaging().sendEachForMulticast({
        tokens: batch.map(item => item.token),

        notification: {
          title: cleanTitle,
          body: cleanMessage
        },

        data: {
          type: "promotion",
          title: cleanTitle,
          message: cleanMessage,
          url: targetUrl
        },

        webpush: {
          notification: {
            icon: "https://www.skkgnteam.in/Logo.jpg"
          },
          fcmOptions: {
            link: targetUrl
          }
        }
      });

      success += result.successCount;
      failed += result.failureCount;

      result.responses.forEach((response, index) => {
        if (
          !response.success &&
          [
            "messaging/registration-token-not-registered",
            "messaging/invalid-registration-token"
          ].includes(response.error?.code)
        ) {
          invalidRefs.push(batch[index].ref);
        }
      });
    }

    // Remove expired/invalid FCM tokens
    for (const ref of invalidRefs) {
      await ref.delete();
    }

    return res.status(200).json({
      ok: true,
      message: "Promotional notification process completed",
      total: subscribers.length,
      success,
      failed,
      invalidTokensRemoved: invalidRefs.length
    });

  } catch (error) {
    console.error("Promotional notification error:", {
      code: error.code || null,
      message: error.message || null
    });

    if (
      error.code === "auth/id-token-expired" ||
      error.code === "auth/argument-error" ||
      error.code === "auth/invalid-id-token"
    ) {
      return res.status(401).json({
        error: "Admin session expired. Login again."
      });
    }

    return res.status(500).json({
      error: "Could not send promotional notification"
    });
  }
};
