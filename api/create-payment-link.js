const crypto = require("crypto");

function setCors(req, res) {
  const allowedOrigins = [
    "https://skkgnteam.in",
    "https://www.skkgnteam.in"
  ];

  const origin = req.headers.origin;

  if (allowedOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }

  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Vary", "Origin");
}

function sign(value, secret) {
  return crypto
    .createHmac("sha256", secret)
    .update(value)
    .digest("hex");
}

function safeEqual(a, b) {
  if (!a || !b) return false;

  const x = Buffer.from(a);
  const y = Buffer.from(b);

  return (
    x.length === y.length &&
    crypto.timingSafeEqual(x, y)
  );
}

function decrypt(text, secret) {
  const key = crypto
    .createHash("sha256")
    .update(secret)
    .digest();

  const [ivB64, tagB64, encB64] = text.split(".");

  if (!ivB64 || !tagB64 || !encB64) {
    throw new Error("Invalid encrypted payment data");
  }

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(ivB64, "base64url")
  );

  decipher.setAuthTag(Buffer.from(tagB64, "base64url"));

  return Buffer.concat([
    decipher.update(Buffer.from(encB64, "base64url")),
    decipher.final()
  ]).toString("utf8");
}

function getFirebaseAdmin() {
  const serviceAccountText =
    process.env.FIREBASE_SERVICE_ACCOUNT;

  if (!serviceAccountText) {
    throw new Error("Firebase service account is missing");
  }

  const admin = require("firebase-admin");

  if (!admin.apps.length) {
    admin.initializeApp({
      credential: admin.credential.cert(
        JSON.parse(serviceAccountText)
      )
    });
  }

  return admin;
}

module.exports = async (req, res) => {
  setCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  if (req.method !== "GET") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  try {
    const token = String(req.query.token || "");
    const dot = token.lastIndexOf(".");

    if (dot < 1) {
      return res.status(400).json({
        error: "Invalid token"
      });
    }

    const payload = token.slice(0, dot);
    const signature = token.slice(dot + 1);

    const tokenSecret = process.env.CALLBACK_TOKEN_SECRET;
    const encryptionSecret = process.env.COMPLAINT_ENCRYPTION_SECRET;
    const keyId = process.env.RAZORPAY_KEY_ID;
    const keySecret = process.env.RAZORPAY_KEY_SECRET;

    if (
      !tokenSecret ||
      !encryptionSecret ||
      !keyId ||
      !keySecret
    ) {
      return res.status(500).json({
        error: "Server secrets are missing"
      });
    }

    if (!safeEqual(sign(payload, tokenSecret), signature)) {
      return res.status(401).json({
        error: "Invalid verification token"
      });
    }

    const info = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (!info.exp || Date.now() > info.exp) {
      return res.status(401).json({
        error: "Verification token expired"
      });
    }

    if (!info.link_id || !info.reference_id) {
      return res.status(400).json({
        error: "Invalid payment details"
      });
    }

    const auth = Buffer.from(
      `${keyId}:${keySecret}`
    ).toString("base64");

    const razorpayResponse = await fetch(
      `https://api.razorpay.com/v1/payment_links/${encodeURIComponent(info.link_id)}`,
      {
        headers: {
          Authorization: `Basic ${auth}`
        }
      }
    );

    const link = await razorpayResponse.json();

    if (!razorpayResponse.ok) {
      return res.status(502).json({
        error: "Could not verify Payment Link"
      });
    }

    if (
      link.status !== "paid" ||
      link.reference_id !== info.reference_id ||
      link.amount_paid < link.amount
    ) {
      return res.status(400).json({
        error: "Payment is not verified"
      });
    }

    const notes = link.notes || {};

    const encrypted = Object.keys(notes)
      .filter(key => /^skkgn_\d+$/.test(key))
      .sort((a, b) => {
        return Number(a.split("_")[1]) -
          Number(b.split("_")[1]);
      })
      .map(key => notes[key])
      .join("");

    if (!encrypted) {
      return res.status(400).json({
        error: "Payment data not found"
      });
    }

    const complaint = JSON.parse(
      decrypt(encrypted, encryptionSecret)
    );

    // CONSULTATION PAYMENT
    if (complaint.purpose === "consultation") {
      const isDirectAppBooking =
        complaint.returnTo === "app";

      const validCustomer =
        typeof complaint.name === "string" &&
        complaint.name.trim().length > 0 &&
        typeof complaint.mobile === "string" &&
        /^[0-9]{10,15}$/.test(complaint.mobile);

      const validConsultation =
        isDirectAppBooking
          ? (
              typeof complaint.reason === "string" &&
              complaint.reason.trim().length > 0 &&
              complaint.reason.trim().length <= 1000
            )
          : (
              typeof complaint.advocateId === "string" &&
              complaint.advocateId.trim().length > 0 &&
              typeof complaint.advocateName === "string" &&
              complaint.advocateName.trim().length > 0
            );

      if (
        link.amount !== 9900 ||
        link.amount_paid < 9900 ||
        !info.payment_id ||
        !validCustomer ||
        !validConsultation
      ) {
        return res.status(400).json({
          error: "Consultation payment verification failed"
        });
      }

      const admin = getFirebaseAdmin();
      const db = admin.firestore();
      const bookingId = info.reference_id;

      const bookingRef = db
        .collection("advocateConsultations")
        .doc(bookingId);

      const bookingData = {
        bookingId,
        bookingType: isDirectAppBooking
          ? "Direct Consultation"
          : "Advocate Consultation",
        advocateId: isDirectAppBooking
          ? null
          : complaint.advocateId,
        advocateName: isDirectAppBooking
          ? "SK KGN TEAM"
          : complaint.advocateName,
        customerName: complaint.name.trim(),
        customerMobile: complaint.mobile,
        consultationReason: isDirectAppBooking
          ? complaint.reason.trim()
          : "",
        amount: 99,
        currency: "INR",
        paymentStatus: "Completed",
        status: "New",
        razorpayPaymentId: info.payment_id,
        paymentLinkId: info.link_id,
        referenceId: info.reference_id,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
      };

      await db.runTransaction(async (transaction) => {
        const existing = await transaction.get(bookingRef);

        if (!existing.exists) {
          transaction.create(bookingRef, bookingData);
        } else {
          const saved = existing.data();

          if (
            saved.razorpayPaymentId !== info.payment_id ||
            saved.paymentLinkId !== info.link_id
          ) {
            throw new Error("Consultation booking reference conflict");
          }
        }
      });

      return res.status(200).json({
        ok: true,
        paymentStatus: "Completed",
        razorpayPaymentId: info.payment_id,
        paymentLinkId: info.link_id,
        referenceId: info.reference_id,
        consultation: true,
        bookingId
      });
    }

    // ANDROID APP PAID COMPLAINT
    if (complaint.returnTo === "app") {
      const planAmounts = {
        Basic: 9900,
        Advance: 19900,
        Premium: 29900
      };

      const expectedAmount = planAmounts[complaint.plan];

      if (
        !expectedAmount ||
        link.amount !== expectedAmount ||
        link.amount_paid < expectedAmount ||
        !info.payment_id ||
        !complaint.claimToken ||
        !/^[a-f0-9]{64}$/i.test(complaint.claimToken) ||
        !complaint.name ||
        !complaint.mobile ||
        !complaint.subject ||
        !complaint.details
      ) {
        return res.status(400).json({
          error: "App complaint payment verification failed"
        });
      }

      const admin = getFirebaseAdmin();
      const db = admin.firestore();

      const complaintId = "SKKGN-" + info.reference_id;

      const complaintRef = db
        .collection("complaints")
        .doc(info.reference_id);

      const claimTokenHash = crypto
        .createHash("sha256")
        .update(complaint.claimToken)
        .digest("hex");

      await db.runTransaction(async (transaction) => {
        const existing = await transaction.get(complaintRef);

        if (!existing.exists) {
          transaction.create(complaintRef, {
            complaintId,
            name: complaint.name,
            mobile: complaint.mobile,
            email: complaint.email || "",
            subject: complaint.subject,
            details: complaint.details,
            complaintType: "Personal Complaint",
            category: complaint.category || "Public Grievance",
            state: complaint.state || "",
            district: complaint.district || "",
            village: complaint.village || "",
            department: complaint.department || "",
            plan: complaint.plan,
            status: "Submitted",
            paymentStatus: "Completed",
            razorpayPaymentId: info.payment_id,
            paymentLinkId: info.link_id,
            referenceId: info.reference_id,
            claimTokenHash,
            createdAt:
              admin.firestore.FieldValue.serverTimestamp()
          });
        } else {
          const saved = existing.data();

          if (
            saved.razorpayPaymentId !== info.payment_id ||
            saved.claimTokenHash !== claimTokenHash
          ) {
            throw new Error("Payment reference conflict");
          }
        }
      });

      return res.status(200).json({
        ok: true,
        paymentStatus: "Completed",
        razorpayPaymentId: info.payment_id,
        paymentLinkId: info.link_id,
        referenceId: info.reference_id,
        complaintId,
        claimToken: complaint.claimToken,
        complaint
      });
    }

    // EXISTING WEBSITE COMPLAINT PAYMENT RESPONSE
    return res.status(200).json({
      ok: true,
      paymentStatus: "Completed",
      razorpayPaymentId: info.payment_id,
      paymentLinkId: info.link_id,
      referenceId: info.reference_id,
      complaint
    });

  } catch (e) {
    console.error("Payment verification error:", e);

    return res.status(500).json({
      error: "Verification failed"
    });
  }
};