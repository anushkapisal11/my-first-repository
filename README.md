# FraudShield — AI Fraud Link Detector
### BE Third Year Project

---

## 📁 Files
```
fraud_detector/
├── app.py              ← Flask Backend (AI Logic)
├── requirements.txt    ← Python Libraries
├── RUN_PROJECT.bat     ← Double-click करून चालवा!
└── templates/
    └── index.html      ← Frontend (UI)
```

---

## 🚀 Project कसे चालवायचे (Windows)

### Method 1 — Easy (Double Click)
1. `fraud_detector` folder उघडा
2. `RUN_PROJECT.bat` वर double-click करा
3. Browser मध्ये उघडेल: **http://localhost:5000**

### Method 2 — Manual (CMD)
```cmd
cd fraud_detector
pip install flask
python app.py
```

---

## ✅ Features
- 🔴 **Single URL Check** — एक link तपासा
- 🟡 **Bulk URL Check** — एकाच वेळी अनेक links
- 📊 **Risk Score** — 0 ते 100 score
- 📋 **Detection Flags** — काय suspicious आहे ते explain करतो
- 🕐 **History** — मागील सर्व checks साठवतो
- 📈 **Live Stats** — Dashboard

## 🧠 AI Detection Logic
- HTTP vs HTTPS check
- IP Address as domain
- Suspicious TLDs (.xyz, .tk, .ml)
- Brand name spoofing (fake-google.com)
- Suspicious keywords (login, verify, account)
- URL shortener detection
- @ symbol trick
- Embedded URL detection
- Long subdomain analysis
- URL length analysis

---

## 📊 Project Info
- **Language:** Python (Flask)
- **Frontend:** HTML5, CSS3, Vanilla JS
- **Algorithm:** Rule-based + Heuristic AI
- **College Project:** BE Third Year CSE/IT
