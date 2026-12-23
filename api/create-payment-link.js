const crypto = require("crypto");

const PLANS = {
  Basic: {
    amount: 9900,
    description: "Basic Service Professional Complaint Draft"
  },
  Advance: {
    amount: 19900,
    description: "Advance Service Professional Complaint"
  },
  Premium: {
    amount: 29900,
    description:
      "Draft + Lodge + Feedback + Reminder + Follow-up + 1 Re-Complaint"
  },
  Consultation: {
    amount: 9900,
    description: "SK KGN TEAM Direct Consultation - Rs. 99"
  }
};

function setCors(req, res) {
  const allowedOrigins = [
    "https://skkgnteam.in",
    "https://www.skkgnteam.in"
  ];

  const origin = req.headers.origin;

  if (allowedOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }

  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Vary", "Origin");
}

function encrypt(text, secret) {
  const key = crypto
    .createHash("sha256")
    .update(secret)
    .digest();

  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    key,
    iv
  );

  const encrypted = Buffer.concat([
    cipher.update(text, "utf8"),
    cipher.final()
  ]);

  return [
    iv.toString("base64url"),
    cipher.getAuthTag().toString("base64url"),
    encrypted.toString("base64url")
  ].join(".");
}

module.exports = async (req, res) => {
  setCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  try {
    const {
      purpose,
      plan,
      name,
      mobile,
      subject,
      details,
      reason,
      advocateId,
      advocateName,
      returnTo
    } = req.body || {};

    const isConsultation = purpose === "consultation";
    const isAppBooking = isConsultation && returnTo === "app";

    const selectedPlan = isConsultation
      ? PLANS.Consultation
      : PLANS[plan];

    if (!selectedPlan) {
      return res.status(400).json({
        error: "Invalid plan selected"
      });
    }

    let cleanName;
    let cleanMobile;
    let paymentData;

    // DIRECT APP CONSULTATION / EXISTING WEBSITE CONSULTATION
    if (isConsultation) {
      cleanName = String(name || "").trim();
      cleanMobile = String(mobile || "").trim();

      if (!cleanName || !cleanMobile) {
        return res.status(400).json({
          error: "Name and mobile number are required"
        });
      }

      if (!/^[0-9]{10,15}$/.test(cleanMobile)) {
        return res.status(400).json({
          error: "Enter a valid mobile number"
        });
      }

      if (isAppBooking) {
        const cleanReason = String(reason || "").trim();

        if (!cleanReason || cleanReason.length > 1000) {
          return res.status(400).json({
            error: "Enter consultation reason (maximum 1000 characters)"
          });
        }

        paymentData = {
          purpose: "consultation",
          name: cleanName,
          mobile: cleanMobile,
          reason: cleanReason,
          returnTo: "app",
          amount: 99
        };

      } else {
        // Existing website advocate consultation remains supported.
        const cleanAdvocateId = String(advocateId || "").trim();
        const cleanAdvocateName = String(advocateName || "").trim();

        if (!cleanAdvocateId || !cleanAdvocateName) {
          return res.status(400).json({
            error: "Advocate details are required"
          });
        }

        paymentData = {
          purpose: "consultation",
          name: cleanName,
          mobile: cleanMobile,
          advocateId: cleanAdvocateId,
          advocateName: cleanAdvocateName,
          amount: 99
        };
      }

    } else {
      // COMPLAINT PAYMENT
      if (!name || !mobile || !subject || !details) {
        return res.status(400).json({
          error: "Required complaint details are missing"
        });
      }

      cleanName = String(name).trim();
      cleanMobile = String(mobile).trim();

      const cleanSubject = String(subject).trim();
      const cleanDetails = String(details).trim();

      if (!cleanName || !cleanMobile || !cleanSubject || !cleanDetails) {
        return res.status(400).json({
          error: "Complaint details cannot be empty"
        });
      }

      if (!/^[0-9]{10,15}$/.test(cleanMobile)) {
        return res.status(400).json({
          error: "Enter a valid mobile number"
        });
      }

      if (cleanDetails.length > 1500) {
        return res.status(400).json({
          error: "Complaint description is too long"
        });
      }

      paymentData = {
        name: cleanName,
        mobile: cleanMobile,
        subject: cleanSubject,
        details: cleanDetails,
        plan: String(plan),
        returnTo: returnTo === "app" ? "app" : "web",
        ...(returnTo === "app"
          ? {
              claimToken: crypto.randomBytes(32).toString("hex")
            }
          : {})
      };
    }

    // ENVIRONMENT VARIABLES
    const keyId = process.env.RAZORPAY_KEY_ID;
    const keySecret = process.env.RAZORPAY_KEY_SECRET;
    const encryptionSecret = process.env.COMPLAINT_ENCRYPTION_SECRET;

    if (!keyId || !keySecret || !encryptionSecret) {
      return res.status(500).json({
        error: "Server environment variables are missing"
      });
    }

    // UNIQUE REFERENCE ID
    const referenceId =
      "SKKGN" +
      Date.now().toString(36).toUpperCase() +
      crypto.randomBytes(3).toString("hex").toUpperCase();

    // ENCRYPT PAYMENT DATA
    const encrypted = encrypt(
      JSON.stringify(paymentData),
      encryptionSecret
    );

    const chunks = encrypted.match(/.{1,240}/g) || [];

    if (chunks.length > 15) {
      return res.status(400).json({
        error: "Payment data is too large"
      });
    }

    const notes = {};

    chunks.forEach((value, index) => {
      notes[
        "skkgn_" + String(index + 1).padStart(2, "0")
      ] = value;
    });

    // RAZORPAY AUTHENTICATION
    const auth = Buffer
      .from(`${keyId}:${keySecret}`)
      .toString("base64");

    // CALLBACK URL
    let callbackUrl =
      "https://skkgn-razorpay-backend.vercel.app/api/payment-callback";

    if (returnTo === "app") {
      callbackUrl += "?returnTo=app";
    } else if (isConsultation) {
      callbackUrl += "?returnTo=advocates";
    } else if (returnTo === "store") {
      callbackUrl += "?returnTo=store";
    }

    // CREATE RAZORPAY PAYMENT LINK
    const razorpayResponse = await fetch(
      "https://api.razorpay.com/v1/payment_links",
      {
        method: "POST",
        headers: {
          "Authorization": `Basic ${auth}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          amount: selectedPlan.amount,
          currency: "INR",
          accept_partial: false,
          reference_id: referenceId,
          description: selectedPlan.description,
          customer: {
            name: cleanName,
            contact: cleanMobile
          },
          notes,
          callback_url: callbackUrl,
          callback_method: "get",
          reminder_enable: false
        })
      }
    );

    const data = await razorpayResponse.json();

    if (!razorpayResponse.ok) {
      console.error("Razorpay API Error:", data);

      return res.status(razorpayResponse.status).json({
        error:
          data.error?.description ||
          "Razorpay Payment Link creation failed"
      });
    }

    if (!data.short_url || !data.id) {
      return res.status(502).json({
        error: "Invalid response from Razorpay"
      });
    }

    return res.status(200).json({
      ok: true,
      shortUrl: data.short_url,
      paymentLinkId: data.id,
      referenceId
    });

  } catch (error) {
    console.error("Create Payment Link Error:", error);

    return res.status(500).json({
      error: "Internal server error"
    });
  }
};