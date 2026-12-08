
const admin = require("firebase-admin");
const crypto = require("crypto");

const ALLOWED_ORIGINS = [
  "https://skkgnteam.in",
  "https://www.skkgnteam.in"
];

function initializeFirebase() {
  if (!admin.apps.length) {
    const serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT
    );

    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }
  return admin;
}

module.exports = async (req, res) => {
  const origin = req.headers.origin;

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

    const {
      complaintId,
      claimToken,
      fcmToken
    } = req.body || {};

    if (
      typeof complaintId !== "string" ||
      typeof claimToken !== "string" ||
      typeof fcmToken !== "string" ||
      !complaintId.trim() ||
      claimToken.length < 40 ||
      !fcmToken.trim()
    ) {
      return res.status(400).json({
        error: "Invalid registration details"
      });
    }

    const db = firebase.firestore();

    const query = await db.collection("complaints")
      .where("complaintId", "==", complaintId.trim())
      .limit(1)
      .get();

    if (query.empty) {
      return res.status(404).json({
        error: "Complaint not found"
      });
    }

    const complaint = query.docs[0].data();

    const suppliedHash = crypto
      .createHash("sha256")
      .update(claimToken)
      .digest("hex");

    if (
      !complaint.claimTokenHash ||
      suppliedHash !== complaint.claimTokenHash
    ) {
      return res.status(403).json({
        error: "Registration verification failed"
      });
    }

    await db.collection("complaintPushTokens")
      .doc(complaintId.trim())
      .set({
        fcmToken: fcmToken.trim(),
        updatedAt: admin.firestore.FieldValue.serverTimestamp()
      }, { merge: true });

    return res.status(200).json({
      ok: true,
      message: "Notification registration successful"
    });

  } catch (error) {
    console.error("Push registration error:", error);

    return res.status(500).json({
      error: "Registration failed"
    });
  }
};
