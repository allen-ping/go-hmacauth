package com.cloudedgelab.auth;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.SimpleDateFormat;
import java.util.*;

/**
 * HMAC认证工具类
 * 用于生成符合HMAC认证规范的HTTP请求头
 */
public class HmacAuthUtil {
    
    private final String keyId;
    private final String secretKey;
    private final String algorithm;
    private final String[] signedHeaders;
    private final boolean validateRequestBody;
    
    /**
     * 创建HMAC认证工具
     *
     * @param keyId Access Key ID
     * @param secretKey Secret Key
     * @param algorithm 签名算法 (hmac-sha1, hmac-sha256, hmac-sha512)
     * @param signedHeadersStr 参与签名的请求头，空格分隔
     * @param validateRequestBody 是否验证请求体
     */
    public HmacAuthUtil(String keyId, String secretKey, String algorithm, 
                        String signedHeadersStr, boolean validateRequestBody) {
        this.keyId = keyId;
        this.secretKey = secretKey;
        this.algorithm = algorithm;
        this.signedHeaders = signedHeadersStr.split(" ");
        this.validateRequestBody = validateRequestBody;
    }
    
    /**
     * 使用默认配置创建HMAC认证工具
     *
     * @param keyId Access Key ID
     * @param secretKey Secret Key
     */
    public HmacAuthUtil(String keyId, String secretKey) {
        this(keyId, secretKey, "hmac-sha256", "date @request-target", false);
    }
    
    /**
     * 为HTTP请求添加认证头
     *
     * @param method HTTP方法 (GET, POST等)
     * @param uri 请求URI
     * @param headers 请求头映射
     * @param body 请求体内容（可为null）
     * @return 更新后的请求头映射
     */
    public Map<String, String> sign(String method, URI uri, Map<String, String> headers, byte[] body) throws Exception {
        // 如果没有提供headers，创建新的
        Map<String, String> updatedHeaders = new HashMap<>(headers != null ? headers : new HashMap<>());
        
        // 设置Date头
        String date = getCurrentDate();
        updatedHeaders.put("Date", date);
        
        // 如果需要验证请求体且请求体不为空，添加Digest头
        if (validateRequestBody && body != null && body.length > 0) {
            String digest = calculateDigest(body);
            updatedHeaders.put("Digest", digest);
        }
        
        // 构造签名字符串
        String signingString = buildSigningString(keyId, method, uri, updatedHeaders);
        
        // 计算签名
        String signature = calculateSignature(signingString, secretKey, getJavaAlgorithm(algorithm));
        
        // 构造Authorization头
        String authHeader = buildAuthorizationHeader(keyId, algorithm, String.join(" ", signedHeaders), signature);
        updatedHeaders.put("Authorization", authHeader);
        
        return updatedHeaders;
    }
    
    /**
     * 获取当前GMT日期字符串
     */
    private String getCurrentDate() {
        SimpleDateFormat dateFormat = new SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss z", Locale.US);
        dateFormat.setTimeZone(TimeZone.getTimeZone("GMT"));
        return dateFormat.format(new Date());
    }
    
    /**
     * 计算请求体的摘要
     */
    private String calculateDigest(byte[] body) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(body);
        return "SHA-256=" + Base64.getEncoder().encodeToString(digest);
    }
    
    /**
     * 构建签名字符串
     */
    private String buildSigningString(String keyId, String method, URI uri, Map<String, String> headers) {
        StringBuilder sb = new StringBuilder();
        sb.append(keyId).append("\n");
        
        String path = uri.getPath();
        String query = uri.getQuery();
        String requestTarget = method + " " + path + (query != null && !query.isEmpty() ? "?" + query : "");
        
        for (String header : signedHeaders) {
            if (header.trim().isEmpty()) continue;
            
            if ("@request-target".equals(header)) {
                sb.append(requestTarget).append("\n");
            } else {
                String headerValue = getHeaderCaseInsensitive(headers, header);
                if (headerValue != null) {
                    sb.append(header.toLowerCase()).append(": ").append(headerValue).append("\n");
                }
            }
        }
        
        return sb.toString();
    }
    
    /**
     * 不区分大小写获取请求头
     */
    private String getHeaderCaseInsensitive(Map<String, String> headers, String headerName) {
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(headerName)) {
                return entry.getValue();
            }
        }
        return null;
    }
    
    /**
     * 计算签名
     */
    private String calculateSignature(String signingString, String secretKey, String javaAlgorithm) 
            throws NoSuchAlgorithmException, InvalidKeyException {
        Mac mac = Mac.getInstance(javaAlgorithm);
        SecretKeySpec keySpec = new SecretKeySpec(secretKey.getBytes(StandardCharsets.UTF_8), javaAlgorithm);
        mac.init(keySpec);
        byte[] signatureBytes = mac.doFinal(signingString.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(signatureBytes);
    }
    
    /**
     * 构建Authorization请求头
     */
    private String buildAuthorizationHeader(String keyId, String algorithm, String headers, String signature) {
        return String.format("Signature keyId=\"%s\",algorithm=\"%s\",headers=\"%s\",signature=\"%s\"", 
                keyId, algorithm.toLowerCase(), headers, signature);
    }
    
    /**
     * 将HMAC算法名称转换为Java支持的格式
     */
    private String getJavaAlgorithm(String algorithmName) {
        switch (algorithmName.toLowerCase()) {
            case "hmac-sha1":
                return "HmacSHA1";
            case "hmac-sha256":
                return "HmacSHA256";
            case "hmac-sha512":
                return "HmacSHA512";
            default:
                throw new IllegalArgumentException("不支持的算法: " + algorithmName);
        }
    }
    
    /**
     * 获取调试信息
     */
    public String getDebugInfo(String method, URI uri, Map<String, String> headers, byte[] body) throws Exception {
        String signingString = buildSigningString(keyId, method, uri, headers);
        String javaAlgorithm = getJavaAlgorithm(algorithm);
        String signature = calculateSignature(signingString, secretKey, javaAlgorithm);
        String authHeader = buildAuthorizationHeader(keyId, algorithm, String.join(" ", signedHeaders), signature);
        
        return "最终的签名字符串 (Signing String):\n" + signingString + "\n" +
               "Authorization Header:\n" + authHeader;
    }
}