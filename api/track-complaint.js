
const crypto = require("crypto");
const admin = require("firebase-admin");

function initFirebase() {
  if (admin.apps.length) return admin.firestore();

  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new Error("Firebase service account missing");

  const serviceAccount = JSON.parse(raw);

  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
  });

  return admin.firestore();
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({
      ok: false,
      message: "Method not allowed",
    });
  }

  try {
    const { complaintId, claimToken } = req.body || {};

    if (
      typeof complaintId !== "string" ||
      !complaintId.trim() ||
      typeof claimToken !== "string" ||
      !/^[a-fA-F0-9]{64}$/.test(claimToken)
    ) {
      return res.status(400).json({
        ok: false,
        message: "Valid complaint ID and claim token required",
      });
    }

    const db = initFirebase();

    const snapshot = await db
      .collection("complaints")
      .where("complaintId", "==", complaintId.trim())
      .limit(1)
      .get();

    if (snapshot.empty) {
      return res.status(404).json({
        ok: false,
        message: "Complaint not found",
      });
    }

    const doc = snapshot.docs[0];
    const data = doc.data();

    const savedHash = data.claimTokenHash;

    if (
      typeof savedHash !== "string" ||
      !/^[a-fA-F0-9]{64}$/.test(savedHash)
    ) {
      return res.status(403).json({
        ok: false,
        message: "Tracking access denied",
      });
    }

    const suppliedHash = crypto
      .createHash("sha256")
      .update(claimToken)
      .digest("hex");

    const expected = Buffer.from(savedHash, "hex");
    const actual = Buffer.from(suppliedHash, "hex");

    if (
      expected.length !== actual.length ||
      !crypto.timingSafeEqual(expected, actual)
    ) {
      return res.status(403).json({
        ok: false,
        message: "Invalid tracking credentials",
      });
    }

    return res.status(200).json({
      ok: true,
      complaintId: data.complaintId || complaintId,
      status: data.status || "Submitted",
      paymentStatus: data.paymentStatus || "Unknown",
      subject: data.subject || "",
      plan: data.plan || "",
      submittedAt: data.submittedAt || null,
    });
  } catch (error) {
    console.error("Track complaint error:", error);

    return res.status(500).json({
      ok: false,
      message: "Unable to fetch complaint status",
    });
  }
};
