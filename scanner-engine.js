const WORKER_ENDPOINT = "https://cyberguard-scanner.thienndh-26ns.workers.dev";
// Danh sách tên miền chính thống tại Việt Nam để phát hiện giả mạo (Typosquatting)
const OFFICIAL_DOMAINS = [
  "vietcombank.com.vn", "techcombank.com", "bidv.com.vn", "vietinbank.vn",
  "mbbank.com.vn", "agribank.com.vn", "vpbank.com.vn", "acb.com.vn",
  "dichvucong.gov.vn", "vneid.gov.vn", "gdt.gov.vn", "baohiemxahoi.gov.vn",
  "momo.vn", "zalopay.vn", "shopee.vn", "lazada.vn"
];

// 1. Thuật toán Levenshtein Distance đo độ tương đồng chuỗi
function levenshteinDistance(a, b) {
  const matrix = Array.from({ length: a.length + 1 }, () => Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) matrix[i][0] = i;
  for (let j = 0; j <= b.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        matrix[i][j - 1] + 1,
        matrix[i - 1][j - 1] + cost
      );
    }
  }
  return matrix[a.length][b.length];
}

// 2. Tính Shannon Entropy phát hiện tên miền sinh tự động bởi mã độc (DGA)
function calculateShannonEntropy(str) {
  const len = str.length;
  const freq = {};
  for (const char of str) freq[char] = (freq[char] || 0) + 1;
  return Object.values(freq).reduce((sum, f) => {
    const p = f / len;
    return sum - p * Math.log2(p);
  }, 0);
}

// 3. Phân tích Heuristic cục bộ trước khi gửi lên Cloud
function analyzeUrlLocal(rawUrl) {
  const findings = [];
  let localScore = 0;

  try {
    const normalized = rawUrl.startsWith("http") ? rawUrl : `https://${rawUrl}`;
    const urlObj = new URL(normalized);
    const hostname = urlObj.hostname.toLowerCase().replace(/^www\./, "");

    // Kiểm tra IP trần
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
      localScore += 45;
      findings.push("Sử dụng địa chỉ IP trực tiếp thay vì tên miền hợp pháp.");
    }

    // Kiểm tra từ khóa nhạy cảm kết hợp tên miền lạ
    const brandKeywords = ["vietcombank", "vneid", "dichvucong", "bidv", "mbbank", "techcombank", "momo", "cong-an"];
    const isOfficial = OFFICIAL_DOMAINS.includes(hostname);

    if (!isOfficial) {
      for (const kw of brandKeywords) {
        if (hostname.includes(kw)) {
          localScore += 50;
          findings.push(`Tên miền chứa từ khóa thương hiệu "${kw}" nhưng không thuộc hệ thống chính thống.`);
        }
      }

      // Kiểm tra giả mạo ký tự gần giống (Levenshtein <= 2)
      for (const official of OFFICIAL_DOMAINS) {
        const dist = levenshteinDistance(hostname, official);
        if (dist > 0 && dist <= 2) {
          localScore += 55;
          findings.push(`Nghi vấn giả mạo tên miền chính thức "${official}" (sai khác ${dist} ký tự).`);
        }
      }
    }

    // Kiểm tra Entropy tên miền chính
    const domainLabel = hostname.split(".")[0];
    const entropy = calculateShannonEntropy(domainLabel);
    if (domainLabel.length >= 10 && entropy > 3.6) {
      localScore += 25;
      findings.push(`Độ hỗn loạn ký tự cao (Entropy = ${entropy.toFixed(2)}), dấu hiệu tên miền tạo tự động bởi mã độc.`);
    }

    // Kiểm tra đường dẫn tải trực tiếp file thực thi
    if (/\.(apk|exe|bat|scr|msi|vbs)(\?.*)?$/i.test(urlObj.pathname)) {
      localScore += 60;
      findings.push("Liên kết trỏ trực tiếp tới tệp cài đặt thực thi nguy hiểm (.apk/.exe).");
    }

    return { localScore, findings, entropy: entropy.toFixed(2), isOfficial };
  } catch {
    return { localScore: 20, findings: ["Định dạng URL không hợp lệ."], entropy: "0", isOfficial: false };
  }
}

// 4. Hàm chính: Quét URL toàn diện (Kết hợp Local Heuristic + Cloud Threat Intel)
async function scanUrlDeep(inputUrl) {
  const local = analyzeUrlLocal(inputUrl);
  
  const res = await fetch(WORKER_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ type: "url", target: inputUrl })
  });
  const cloud = await res.json();

  let totalRisk = local.localScore;
  const reasons = [...local.findings];

  if (cloud.gsbThreats && cloud.gsbThreats.length > 0) {
    totalRisk = 100;
    reasons.unshift(`Google Safe Browsing cảnh báo: ${cloud.gsbThreats[0].threatType}`);
  }

  if (cloud.vtMalicious > 0) {
    totalRisk = Math.max(totalRisk, Math.min(100, 60 + cloud.vtMalicious * 10));
    reasons.unshift(`${cloud.vtMalicious}/${cloud.vtTotal} trình diệt virus quốc tế đánh dấu độc hại.`);
  }

  if (cloud.domainAgeDays !== null && cloud.domainAgeDays < 30 && !local.isOfficial) {
    totalRisk += 30;
    reasons.push(`Tên miền mới đăng ký chỉ ${cloud.domainAgeDays} ngày trước (Rủi ro cao).`);
  }

  if (cloud.redirected && cloud.finalUrl !== inputUrl) {
    reasons.push(`Liên kết chuyển hướng ngầm tới: ${cloud.finalUrl}`);
  }

  totalRisk = Math.min(100, totalRisk);

  return {
    riskScore: totalRisk,
    verdict: totalRisk >= 70 ? "NGUY HIỂM CAO" : totalRisk >= 35 ? "CẦN CẢNH GIÁC" : "AN TOÀN",
    reasons: reasons.length > 0 ? reasons : ["Không phát hiện dấu hiệu mã độc hay giả mạo trên các cơ sở dữ liệu."],
    metrics: {
      vtDetections: `${cloud.vtMalicious || 0}/${cloud.vtTotal || 0}`,
      domainAge: cloud.domainAgeDays !== null ? `${cloud.domainAgeDays} ngày` : "Không rõ",
      entropy: local.entropy,
      finalUrl: cloud.finalUrl
    }
  };
}

// 5. Hàm quét Virus tệp tin bằng mã băm SHA-256 (Không tải file lên server)
async function scanFileByHash(file) {
  // Đọc file và tính SHA-256 ngay trên trình duyệt người dùng
  const arrayBuffer = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest("SHA-256", arrayBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const sha256Hex = hashArray.map(b => b.toString(16).padStart(2, "0")).join("");

  const res = await fetch(WORKER_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ type: "hash", target: sha256Hex })
  });
  const cloud = await res.json();

  return {
    fileName: file.name,
    fileSizeKB: (file.size / 1024).toFixed(1),
    sha256: sha256Hex,
    ...cloud
  };
}
// Tầng phòng vệ dự phòng xác định (Heuristic Shield) khi API đám mây gián đoạn
function heuristicShieldFallback(rawInput) {
  const text = (rawInput || "").trim();
  const lower = text.toLowerCase();
  let riskScore = 0;
  const matchedSignals = [];

  // 1. Tập luật Regex & từ khóa trọng số cho ngữ cảnh lừa đảo Việt Nam
  const rules = [
    {
      regex: /\.(apk|exe|bat|scr|msi|vbs)(\b|\?|\/|$)/i,
      score: 45,
      reason: "Chứa tệp cài đặt thực thi ngoài kho ứng dụng chính thống (.APK/.EXE) — nguy cơ chiếm quyền điều khiển thiết bị."
    },
    {
      regex: /(vietcombak|bidv-?vn|techcombak|mbbank-?vn|agribak|vneid-?gov|dichvucong-?vn|gdt-?gov)/i,
      score: 40,
      reason: "Tên miền có dấu hiệu giả mạo thương hiệu ngân hàng hoặc cơ quan nhà nước (Typosquatting)."
    },
    {
      regex: /https?:\/\/[^\s/]+\.(xyz|top|vip|club|online|site|icu|tk|ml|ga|cf)(\/|\b|$)/i,
      score: 30,
      reason: "Sử dụng tên miền mở rộng giá rẻ (.xyz, .top, .vip...) thường bị lợi dụng tạo trang lừa đảo ngắn hạn."
    },
    {
      regex: /https?:\/\/\d{1,3}(\.\d{1,3}){3}/i,
      score: 35,
      reason: "Đường dẫn trỏ trực tiếp tới địa chỉ IP thô thay vì tên miền định danh hợp lệ."
    },
    {
      regex: /(mã\s*otp|smart\s*otp|mật\s*khẩu|cập\s*nhật\s*sinh\s*trắc|khóa\s*tài\s*khoản|đình\s*chỉ\s*giao\s*dịch)/i,
      score: 30,
      reason: "Nội dung yêu cầu thông tin xác thực nhạy cảm (OTP/mật khẩu) hoặc đe dọa khóa tài khoản."
    },
    {
      regex: /(công\s*an|viện\s*kiểm\s*sát|tòa\s*án|lệnh\s*bắt|phạt\s*nguội|quyết\s*toán\s*thuế|trúng\s*thưởng|việc\s*nhẹ\s*lương\s*cao)/i,
      score: 25,
      reason: "Xuất hiện kịch bản thao túng tâm lý quen thuộc (mạo danh cơ quan chức năng, phạt nguội hoặc dụ dỗ việc nhẹ)."
    }
  ];

  rules.forEach((rule) => {
    if (rule.regex.test(text)) {
      riskScore += rule.score;
      matchedSignals.push(rule.reason);
    }
  });

  // Kiểm tra tên miền chính chủ phổ biến để giảm cảnh báo giả
  const trustedDomains = /(vietcombank\.com\.vn|bidv\.com\.vn|techcombank\.com|mbbank\.com\.vn|vneid\.gov\.vn|dichvucong\.gov\.vn|chinhphu\.vn|vku\.udn\.vn)/i;
  if (trustedDomains.test(lower) && riskScore === 0) {
    return {
      level: "AN TOÀN (Dự phòng nội bộ)",
      color: "#16a34a",
      score: 0,
      summary: "Tên miền thuộc danh sách tổ chức chính thống tại Việt Nam và không phát hiện mẫu từ khóa rủi ro.",
      signals: ["Khớp định dạng tên miền chính thức của cơ quan/ngân hàng."]
    };
  }

  riskScore = Math.min(riskScore, 100);
  let level = "THẤP / CẦN THẬN TRỌNG";
  let color = "#0284c7";
  if (riskScore >= 60) {
    level = "NGUY HIỂM CAO (Heuristic Shield)";
    color = "#dc2626";
  } else if (riskScore >= 25) {
    level = "CẢNH BÁO RỦI RO (Heuristic Shield)";
    color = "#d97706";
  }

  return {
    level,
    color,
    score: riskScore,
    summary: matchedSignals.length > 0
      ? `Hệ thống dự phòng phát hiện ${matchedSignals.length} dấu hiệu bất thường trong nội dung kiểm tra.`
      : "Chưa phát hiện từ khóa lừa đảo rõ rệt bằng bộ lọc cục bộ; hãy kiểm tra kỹ người gửi trước khi thao tác.",
    signals: matchedSignals
  };
}
