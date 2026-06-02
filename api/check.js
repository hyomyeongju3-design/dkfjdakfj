const http = require("http");
const https = require("https");
const tls = require("tls");
const dns = require("dns").promises;
const net = require("net");

function send(res, status, body) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.status(status).json(body);
}

function isPrivateAddress(address) {
  if (net.isIP(address) === 4) {
    const parts = address.split(".").map(Number);
    return parts[0] === 10 ||
      parts[0] === 127 ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168) ||
      (parts[0] === 169 && parts[1] === 254) ||
      parts[0] === 0;
  }
  if (net.isIP(address) === 6) {
    const lower = address.toLowerCase();
    return lower === "::1" || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe80");
  }
  return true;
}

async function resolvePublicHost(hostname) {
  const records = await dns.lookup(hostname, { all: true });
  if (!records.length || records.some((record) => isPrivateAddress(record.address))) {
    throw new Error("PRIVATE_HOST");
  }
}

function requestOnce(target, method) {
  return new Promise((resolve, reject) => {
    const client = target.protocol === "https:" ? https : http;
    const req = client.request(target, {
      method,
      timeout: 8000,
      headers: {
        "User-Agent": "security-url-checker/1.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
      }
    }, (response) => {
      response.resume();
      response.on("end", () => {
        resolve({
          statusCode: response.statusCode || 0,
          headers: response.headers,
          location: response.headers.location || null
        });
      });
    });
    req.on("timeout", () => req.destroy(new Error("TIMEOUT")));
    req.on("error", reject);
    req.end();
  });
}

async function fetchWithRedirects(startUrl) {
  let current = new URL(startUrl);
  const redirects = [];
  for (let index = 0; index < 5; index += 1) {
    let result;
    try {
      result = await requestOnce(current, "HEAD");
    } catch (error) {
      result = await requestOnce(current, "GET");
    }
    if ([301, 302, 303, 307, 308].includes(result.statusCode) && result.location) {
      const next = new URL(result.location, current);
      redirects.push({ from: current.href, to: next.href, statusCode: result.statusCode });
      current = next;
      await resolvePublicHost(current.hostname);
      continue;
    }
    return { finalUrl: current.href, redirects, ...result };
  }
  throw new Error("TOO_MANY_REDIRECTS");
}

function getCertificate(hostname) {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      timeout: 8000,
      rejectUnauthorized: false
    }, () => {
      const cert = socket.getPeerCertificate();
      const authorized = socket.authorized;
      const authorizationError = socket.authorizationError || null;
      socket.end();
      resolve({
        authorized,
        authorizationError,
        validFrom: cert.valid_from || null,
        validTo: cert.valid_to || null,
        issuer: cert.issuer?.O || cert.issuer?.CN || null,
        subject: cert.subject?.CN || null
      });
    });
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => resolve(null));
  });
}

function headerValue(headers, name) {
  return headers[name.toLowerCase()] || null;
}

function cookieSummary(headers) {
  const cookies = headers["set-cookie"] || [];
  const list = Array.isArray(cookies) ? cookies : [cookies];
  if (!list.length) return { count: 0, secure: 0, httpOnly: 0, sameSite: 0 };
  return list.reduce((summary, cookie) => {
    const lower = cookie.toLowerCase();
    summary.count += 1;
    if (lower.includes("secure")) summary.secure += 1;
    if (lower.includes("httponly")) summary.httpOnly += 1;
    if (lower.includes("samesite")) summary.sameSite += 1;
    return summary;
  }, { count: 0, secure: 0, httpOnly: 0, sameSite: 0 });
}

function analyze(url, response, certificate) {
  let score = 100;
  const checks = [];
  const final = new URL(response.finalUrl);
  const headers = response.headers;
  const add = (title, message, level, penalty = 0) => {
    score -= penalty;
    checks.push({ title, message, level });
  };

  if (final.protocol === "https:") add("HTTPS 연결", "최종 주소가 HTTPS로 보호됩니다.", "good");
  else add("HTTPS 미사용", "최종 주소가 HTTP입니다. 로그인과 개인정보 보호에 위험합니다.", "bad", 30);

  if (certificate) {
    if (certificate.authorized) add("SSL 인증서", "인증서가 정상적으로 검증되었습니다.", "good");
    else add("SSL 인증서 문제", certificate.authorizationError || "인증서 검증에 실패했습니다.", "bad", 25);

    if (certificate.validTo) {
      const days = Math.ceil((new Date(certificate.validTo).getTime() - Date.now()) / 86400000);
      if (days > 30) add("인증서 만료일", `${days}일 후 만료됩니다.`, "good");
      else if (days > 0) add("인증서 만료 임박", `${days}일 후 만료됩니다. 갱신이 필요합니다.`, "mid", 10);
      else add("인증서 만료", "이미 만료된 인증서입니다.", "bad", 25);
    }
  } else if (final.protocol === "https:") {
    add("SSL 인증서 확인 실패", "인증서 정보를 가져오지 못했습니다.", "mid", 10);
  }

  if (response.statusCode >= 200 && response.statusCode < 400) add("응답 상태", `HTTP ${response.statusCode} 응답을 받았습니다.`, "good");
  else add("응답 상태 문제", `HTTP ${response.statusCode} 응답입니다.`, "mid", 12);

  if (headerValue(headers, "strict-transport-security")) add("HSTS", "HTTPS 강제 정책이 설정되어 있습니다.", "good");
  else add("HSTS 없음", "Strict-Transport-Security 헤더가 없습니다.", "mid", final.protocol === "https:" ? 12 : 0);

  if (headerValue(headers, "content-security-policy")) add("CSP", "Content-Security-Policy 헤더가 있습니다.", "good");
  else add("CSP 없음", "스크립트 삽입 공격을 줄이는 CSP 헤더가 없습니다.", "mid", 12);

  if (headerValue(headers, "x-frame-options")) add("클릭재킹 보호", "X-Frame-Options 헤더가 있습니다.", "good");
  else add("클릭재킹 보호 부족", "X-Frame-Options 헤더가 없습니다.", "mid", 8);

  if (headerValue(headers, "x-content-type-options")) add("콘텐츠 타입 보호", "X-Content-Type-Options 헤더가 있습니다.", "good");
  else add("콘텐츠 타입 보호 부족", "X-Content-Type-Options 헤더가 없습니다.", "mid", 6);

  const cookies = cookieSummary(headers);
  if (!cookies.count) add("쿠키", "응답에서 설정된 쿠키가 없습니다.", "good");
  else {
    if (cookies.secure === cookies.count && cookies.httpOnly === cookies.count) add("쿠키 보안", "쿠키에 Secure와 HttpOnly가 적용되어 있습니다.", "good");
    else add("쿠키 보안 부족", "일부 쿠키에 Secure 또는 HttpOnly가 빠져 있습니다.", "mid", 12);
    if (cookies.sameSite === cookies.count) add("SameSite 쿠키", "쿠키에 SameSite가 적용되어 있습니다.", "good");
    else add("SameSite 부족", "일부 쿠키에 SameSite가 빠져 있습니다.", "mid", 6);
  }

  if (response.redirects.length) add("리다이렉트", `${response.redirects.length}회 리다이렉트 후 최종 주소에 도착했습니다.`, "mid", response.redirects.length > 2 ? 6 : 0);
  else add("리다이렉트", "추가 리다이렉트 없이 응답했습니다.", "good");

  score = Math.max(0, Math.min(100, Math.round(score)));
  return {
    requestedUrl: url.href,
    finalUrl: response.finalUrl,
    score,
    grade: score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : "D",
    statusCode: response.statusCode,
    certificate,
    checks
  };
}

module.exports = async function handler(req, res) {
  if (req.method === "OPTIONS") return send(res, 200, { ok: true });
  if (req.method !== "POST") return send(res, 405, { error: "POST 요청만 지원합니다." });

  try {
    const input = String(req.body?.url || "").trim();
    const url = new URL(input);
    if (!["http:", "https:"].includes(url.protocol)) {
      return send(res, 400, { error: "http 또는 https URL만 검사할 수 있습니다." });
    }
    await resolvePublicHost(url.hostname);
    const response = await fetchWithRedirects(url.href);
    const final = new URL(response.finalUrl);
    const certificate = final.protocol === "https:" ? await getCertificate(final.hostname) : null;
    return send(res, 200, analyze(url, response, certificate));
  } catch (error) {
    const code = error.message;
    if (code === "PRIVATE_HOST") return send(res, 400, { error: "내부망, localhost, 사설 IP 주소는 검사할 수 없습니다." });
    if (code === "TOO_MANY_REDIRECTS") return send(res, 400, { error: "리다이렉트가 너무 많습니다." });
    if (code === "Invalid URL") return send(res, 400, { error: "올바른 URL을 입력하세요. 예: https://example.com" });
    return send(res, 500, { error: "검사 중 오류가 발생했습니다.", detail: code });
  }
};
