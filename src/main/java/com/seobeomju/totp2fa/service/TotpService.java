package com.seobeomju.totp2fa.service;

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.MultiFormatWriter;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.seobeomju.totp2fa.domain.User;
import com.seobeomju.totp2fa.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.apache.commons.codec.binary.Base32;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.security.InvalidKeyException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;

/**
 * TOTP(Time-based One-Time Password)를 생성/검증하고,
 * 사용자별 시크릿을 AES-GCM으로 안전하게 저장하기 위한 서비스.
 *
 * 사용 라이브러리:
 *  - eatthepath/java-otp : TOTP 코드 생성 (RFC 6238 구현체)
 *  - Apache Commons Codec : Base32 인코딩/디코딩
 *  - ZXing : otpauth URL을 QR 코드 이미지로 변환
 */
@Service
@RequiredArgsConstructor
public class TotpService {

    private final UserRepository userRepository;
    private final AesGcmCryptoService aesGcmCryptoService;

    /**
     * 30초마다 바뀌는 6자리 TOTP 생성기.
     * - Time step: 30초
     * - digits: 라이브러리 기본 설정(6자리) 사용
     * - 알고리즘: HmacSHA1 (java-otp 기본값)
     */
    private final TimeBasedOneTimePasswordGenerator totp =
            new TimeBasedOneTimePasswordGenerator(Duration.ofSeconds(30));

    /** 시크릿 생성용 보안 난수 생성기 */
    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Google Authenticator와 호환되는 Base32 인코더.
     * - OTP 시크릿은 대부분 Base32로 표현한다.
     */
    private final Base32 base32 = new Base32();

    /**
     * 160bit(20바이트) 랜덤 바이트 배열을 생성한 뒤,
     * Google Authenticator에서 사용하는 Base32 문자열로 변환하여 반환한다.
     *
     * - 20바이트 × 8bit = 160bit
     * - RFC 4226 및 여러 구현에서 160bit 시크릿을 많이 사용한다.
     */
    public String generateSecret() {
        // 1) 랜덤 시크릿(바이너리) 생성
        byte[] randomBytes = new byte[20]; // 160bit
        secureRandom.nextBytes(randomBytes);

        // 2) Base32 문자열로 인코딩
        String secret = base32.encodeToString(randomBytes);

        // 3) 일부 앱은 Base32 padding("=") 없는 형식을 기대하므로 제거
        secret = secret.replace("=", "");

        return secret;
    }

    /**
     * [중요] 사용자에 대해 TOTP 시크릿을 새로 발급하는 로직.
     *
     * 1) Base32 평문 시크릿을 생성하고
     * 2) AES-GCM으로 암호화해서 User 엔티티에 저장한 후
     * 3) 화면/QR에 사용할 "평문 시크릿(Base32)"을 반환한다.
     *
     * 여기서 반환되는 값은 오직 QR 생성/설정 용도이며,
     * 실제 DB에는 절대로 평문 시크릿이 저장되지 않는다.
     */
    public String enrollUserSecret(User user) {
        // 1) 평문 Base32 시크릿 생성
        String plainSecret = generateSecret();

        // 2) 시크릿을 AES-GCM으로 암호화하여 DB에 저장
        String encrypted = aesGcmCryptoService.encryptToBase64(plainSecret);
        user.setTotpSecret(encrypted);   // DB 컬럼에는 암호문만 저장
        // user.setTwoFactorEnabled(true); // 필요시, 등록 시점에 바로 활성화할 수도 있음
        userRepository.save(user);

        // 3) QR 코드 생성이나 Authenticator 등록을 위해 평문 시크릿 리턴
        return plainSecret;
    }

    /**
     * DB에 저장된(암호화된) 시크릿을 기준으로
     * 사용자가 입력한 TOTP 코드가 유효한지 검증한다.
     *
     * - 컨트롤러에서는 user 엔티티만 넘기면 되고,
     *   내부에서 암호화/복호화 및 TOTP 생성까지 모두 처리한다.
     */
    public boolean verifyUserCode(User user, int code) {
        String encrypted = user.getTotpSecret();
        if (encrypted == null || encrypted.isBlank()) {
            return false;
        }

        // 1) DB에 저장된 암호문을 AES-GCM으로 복호화하여 평문 Base32 시크릿으로 복원
        String secretBase32 = aesGcmCryptoService.decryptFromBase64(encrypted);

        // 2) 평문 시크릿과 사용자가 입력한 코드로 실제 검증 수행
        return verifyCodeWithPlainSecret(secretBase32, code);
    }

    /**
     * 평문 Base32 시크릿과 사용자가 입력한 코드를 비교하여
     * 현재 시각 기준 TOTP가 맞는지 확인한다.
     *
     * 필요하다면 ±1 step(이전/다음 30초)까지 허용하는 로직으로 확장 가능하다.
     */
    private boolean verifyCodeWithPlainSecret(String secretBase32, int code) {
        if (secretBase32 == null || secretBase32.isBlank()) {
            return false;
        }

        // 1) Base32 문자열 → 바이너리 시크릿 복원
        byte[] secretBytes = base32.decode(secretBase32);

        // 2) java-otp 라이브러리가 요구하는 SecretKey 객체로 포장
        SecretKey secretKey = new SecretKeySpec(secretBytes, totp.getAlgorithm());

        int expected;
        try {
            // 3) 현재 시각(Instant.now()) 기준 서버에서 생성한 TOTP 코드
            expected = totp.generateOneTimePassword(secretKey, Instant.now());
        } catch (InvalidKeyException e) {
            // 잘못된 키 형식 등으로 인해 코드 생성 실패
            return false;
        }

        // 4) 기본 구현: 현재 step(30초 구간)에서만 일치 여부를 체크
        return expected == code;
    }

    /**
     * 디버깅용 메서드.
     * - 평문 시크릿을 입력받아 서버에서 계산한
     *   "현재 기준 TOTP 코드"를 반환한다.
     * - 개발 중 Authenticator 앱과 값이 맞는지 검증하는 용도로만 사용.
     *   실제 서비스에서는 화면에 노출하면 안 된다.
     */
    public int generateCurrentCodeForDebug(String secretBase32) {
        byte[] secretBytes = base32.decode(secretBase32);
        SecretKey secretKey = new SecretKeySpec(secretBytes, totp.getAlgorithm());

        try {
            return totp.generateOneTimePassword(secretKey, Instant.now());
        } catch (InvalidKeyException e) {
            throw new IllegalStateException("TOTP 코드 생성 실패(debug용)", e);
        }
    }

    /**
     * User 엔티티에 저장된 암호화된 시크릿을 복호화하여
     * 다시 평문 Base32 시크릿으로 돌려준다.
     *
     * - QR 코드 생성이나 디버그 코드 확인에 사용.
     * - 컨트롤러 쪽에서 user만 넘기고, 복호화는 서비스에서 책임진다.
     */
    public String decryptUserSecret(User user) {
        String encrypted = user.getTotpSecret();
        if (encrypted == null || encrypted.isBlank()) {
            return null;
        }
        return aesGcmCryptoService.decryptFromBase64(encrypted);
    }

    /**
     * Google Authenticator와 호환되는 otpauth URL을 생성한다.
     *
     * 형식:
     *  otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&digits=6&period=30
     *
     * - issuer: 서비스/기관 이름 (보고서에서는 시스템 이름으로 설명 가능)
     * - account: 보통 username이나 이메일 등을 사용
     */
    public String createOtpAuthUrl(String username, String plainSecret) {
        String issuer = "PKNU-TOTP"; // 과제 보고서에서 시스템 이름처럼 사용
        return String.format(
                "otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=6&period=30",
                issuer, username, plainSecret, issuer
        );
    }

    /**
     * ZXing 라이브러리를 사용해 otpauth URL을 QR 코드 이미지(PNG) 바이트 배열로 생성한다.
     *
     * 컨트롤러에서는 이 바이트 배열을 다시 Base64로 인코딩하여
     * <img src="data:image/png;base64, ..."> 형태로 화면에 출력할 수 있다.
     */
    public byte[] generateQrCodeImage(String otpAuthUrl) {
        try {
            int size = 250; // QR 이미지 한 변의 크기 (픽셀)

            // 1) otpauth URL 문자열을 QR 코드(2D 바코드) 행렬(BitMatrix)로 변환
            BitMatrix matrix = new MultiFormatWriter().encode(
                    otpAuthUrl, BarcodeFormat.QR_CODE, size, size
            );

            // 2) BitMatrix → PNG 포맷 바이너리 데이터로 변환
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(matrix, "PNG", out);

            return out.toByteArray();
        } catch (Exception e) {
            throw new IllegalStateException("QR 코드 생성 실패", e);
        }
    }
}
