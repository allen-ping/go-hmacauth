// 从环境变量中获取 ak/sk
const keyId = pm.environment.get("ACCESS_KEY");
const secretKey = pm.environment.get("SECRET_KEY");

// --- 可配置参数 ---

// 签名算法, 支持: HmacSHA1, HmacSHA256, HmacSHA512
const algorithm = "hmac-sha256"; 
// 参与签名的请求头 (注意顺序)
// @request-target 是一个特殊的占位符，代表请求行 'method path?query'
const signedHeaders = "date @request-target"; 
// 是否开启请求体校验 (如果服务端开启了, 这里也需要开启)
const validateRequestBody = false; 

// --- 脚本正文 ---

if (!keyId || !secretKey) {
    throw new Error("请在 Apifox 环境变量中设置 ACCESS_KEY 和 SECRET_KEY");
}

// 1. 设置 Date 请求头
const date = new Date().toGMTString();
pm.request.headers.upsert({
    key: 'Date',
    value: date
});

// 2. 如果开启了请求体校验，计算 Digest 并添加到请求头
if (validateRequestBody && pm.request.body && pm.request.body.raw) {
    const body = pm.request.body.raw;
    const digest = 'SHA-256=' + CryptoJS.enc.Base64.stringify(CryptoJS.SHA256(body));
    pm.request.headers.upsert({
        key: 'Digest',
        value: digest
    });
}

// 3. 构造签名字符串 (Signing String)
let signingString = `${keyId}\n`;

const method = pm.request.method;
let path = pm.request.url.getPath();
if (pm.request.url.query.count()) {
    path += '?' + pm.request.url.query.toString();
}

const requestTarget = `${method} ${path}`;

const headersToSign = signedHeaders.split(" ");
headersToSign.forEach(header => {
    if (header.trim() === "") return;

    if (header === "@request-target") {
        signingString += `${requestTarget}\n`;
    } else {
        // 使用 .get() 来获取请求头的值，它不区分大小写
        const headerValue = pm.request.headers.get(header);
        if (headerValue) {
            signingString += `${header.toLowerCase()}: ${headerValue}\n`;
        }
    }
});


// 4. 计算签名
// 注意：CryptoJS 的 Hmac 算法会自动处理字符串和密钥
const signature = CryptoJS.enc.Base64.stringify(CryptoJS.HmacSHA256(signingString, secretKey));

// 5. 构造 Authorization 请求头
const authHeader = `Signature keyId="${keyId}",algorithm="${algorithm.toLowerCase()}",headers="${signedHeaders}",signature="${signature}"`;

pm.request.headers.upsert({
    key: 'Authorization',
    value: authHeader
});

// --- 调试输出 ---
console.log("最终的签名字符串 (Signing String):",signingString);
console.log("Authorization Header:", authHeader);