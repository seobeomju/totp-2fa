package com.seobeomju.totp2fa.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * AES-GCM 모드로 문자열을 암호화/복호화하는 서비스.
 *
 * - TOTP 시크릿(사용자 2FA 비밀키)을 평문으로 DB에 저장하지 않고
 *   AES-256-GCM으로 암호화해서 저장하기 위해 사용한다.
 * - GCM 모드는 암호화(기밀성) 뿐만 아니라 인증 태그를 통해
 *   데이터 위·변조 여부(무결성)까지 함께 검증할 수 있다.
 */
@Service
public class AesGcmCryptoService {

    /**
     * 애플리케이션 설정(application.yml)에 정의한 AES 키(Base64).
     *
     * app:
     *   aes:
     *     key-base64: "exMoD1xEAzQECsVkLdAiGVqCboWnKe+93kVNJ85yDow="
     *
     * 위와 같이 32바이트(256bit) 키를 Base64로 인코딩해 사용한다.
     */
    private final SecretKey secretKey;

    /** GCM에서 일반적으로 사용하는 IV(Nonce) 길이: 12바이트(96bit) */
    private static final int IV_LENGTH = 12;

    /** GCM 인증 태그 길이(bit 단위). 128bit(16바이트)를 많이 사용한다. */
    private static final int TAG_LENGTH_BIT = 128;

    /** 매 암호화 시마다 새 IV를 생성하기 위한 보안 난수 생성기 */
    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * 생성자에서 Base64로 인코딩된 키 문자열을 주입받아
     * 실제 AES SecretKey 객체로 변환한다.
     */
    public AesGcmCryptoService(@Value("${app.aes.key-base64}") String keyBase64) {
        // Base64 문자열 → 원본 키 바이트 배열
        byte[] keyBytes = Base64.getDecoder().decode(keyBase64);

        // AES-256을 사용하기 위해 32바이트(256bit)인지 한 번 더 확인
        // (키 길이가 잘못 설정된 경우, 애플리케이션 시작 시점에 바로 예외 발생)
        if (keyBytes.length != 32) {
            throw new IllegalArgumentException("AES 키는 256bit(32바이트)여야 합니다. 현재 길이: " + keyBytes.length);
        }

        // JCE에서 사용하는 AES SecretKey 객체 생성
        this.secretKey = new SecretKeySpec(keyBytes, "AES");
    }

    /**
     * 평문 문자열을 AES/GCM/NoPadding 알고리즘으로 암호화한다.
     *
     * 1) 12바이트 랜덤 IV 생성
     * 2) AES-GCM으로 평문을 암호화 → [cipher + authTag] 바이트 배열
     * 3) [IV][cipher+tag] 형식으로 하나의 바이트 배열로 합침
     * 4) DB 저장을 위해 다시 Base64 문자열로 인코딩하여 반환
     *
     * 최종적으로 DB에는 이 Base64 문자열 한 줄만 저장하면 된다.
     */
    public String encryptToBase64(String plainText) {
        try {
            // 1) GCM용 12바이트 IV(Nonce) 생성
            byte[] iv = new byte[IV_LENGTH];
            secureRandom.nextBytes(iv);

            // 2) Cipher를 AES/GCM/NoPadding 모드로 초기화 (암호화 모드)
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BIT, iv);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);

            // 3) 평문 → UTF-8 바이트 변환 후 암호화
            byte[] cipherBytes = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

            // 4) 나중에 복호화할 수 있도록 [IV][CIPHER+TAG] 구조로 묶어서 저장
            byte[] result = ByteBuffer.allocate(iv.length + cipherBytes.length)
                    .put(iv)
                    .put(cipherBytes)
                    .array();

            // 5) 바이너리 데이터를 Base64 문자열로 바꿔 DB에 저장
            return Base64.getEncoder().encodeToString(result);

        } catch (Exception e) {
            // Cipher 설정 오류, 키 길이 문제, JCE 예외 등을 한 번에 처리
            throw new IllegalStateException("AES-GCM 암호화 실패", e);
        }
    }

    /**
     * encryptToBase64() 에서 생성한 Base64 문자열을 다시 복호화한다.
     *
     * 1) Base64 → [IV + cipher+tag] 바이트 배열 복원
     * 2) 앞 12바이트를 IV로 분리, 나머지는 암호문+태그 영역
     * 3) 같은 키/IV로 AES-GCM 복호화 수행
     * 4) GCM 인증 태그 검증이 통과하면 원래의 평문 문자열을 반환
     */
    public String decryptFromBase64(String encryptedBase64) {
        try {
            // 1) DB에 저장된 Base64 문자열 → 원본 바이트 배열 복원
            byte[] allBytes = Base64.getDecoder().decode(encryptedBase64);
            ByteBuffer buffer = ByteBuffer.wrap(allBytes);

            // 2) 앞쪽 12바이트는 IV, 나머지는 암호문+태그
            byte[] iv = new byte[IV_LENGTH];
            buffer.get(iv);
            byte[] cipherBytes = new byte[buffer.remaining()];
            buffer.get(cipherBytes);

            // 3) 복호화 모드로 Cipher 초기화
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BIT, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);

            // 4) GCM 인증 태그 검증 + 복호화
            byte[] plainBytes = cipher.doFinal(cipherBytes);

            // 5) UTF-8 문자열로 변환하여 반환
            return new String(plainBytes, StandardCharsets.UTF_8);

        } catch (Exception e) {
            // 키/IV 불일치, 데이터 손상, 인증 태그 검증 실패 등
            throw new IllegalStateException("AES-GCM 복호화 실패", e);
        }
    }
}
