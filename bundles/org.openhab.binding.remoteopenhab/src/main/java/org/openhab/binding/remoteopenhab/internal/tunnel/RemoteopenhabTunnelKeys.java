/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.binding.remoteopenhab.internal.tunnel;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * Key handling for the tunnel between an edge openHAB server and a central openHAB server.
 *
 * An edge server is identified by an Ed25519 key pair. It proves the possession of its private key by signing a
 * nonce chosen by the central server.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public final class RemoteopenhabTunnelKeys {

    public static final int NONCE_BYTES = 32;

    private static final String KEY_ALGORITHM = "Ed25519";
    private static final String DIGEST_ALGORITHM = "SHA-256";
    private static final int FINGERPRINT_BYTES = 16;
    private static final int FINGERPRINT_GROUP_LENGTH = 4;

    // Prepended to the signed nonce so that a signature can never be valid outside this protocol
    private static final byte[] SIGNATURE_CONTEXT = "remoteopenhab-tunnel-v1\n".getBytes(StandardCharsets.US_ASCII);

    private static final SecureRandom RANDOM = new SecureRandom();

    private RemoteopenhabTunnelKeys() {
    }

    public static KeyPair generateKeyPair() {
        try {
            return KeyPairGenerator.getInstance(KEY_ALGORITHM).generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(KEY_ALGORITHM + " is not provided by the Java runtime", e);
        }
    }

    public static String encode(Key key) {
        return Base64.getEncoder().encodeToString(key.getEncoded());
    }

    public static PublicKey decodePublicKey(String encodedKey) throws GeneralSecurityException {
        return KeyFactory.getInstance(KEY_ALGORITHM).generatePublic(new X509EncodedKeySpec(decode(encodedKey)));
    }

    public static PrivateKey decodePrivateKey(String encodedKey) throws GeneralSecurityException {
        return KeyFactory.getInstance(KEY_ALGORITHM).generatePrivate(new PKCS8EncodedKeySpec(decode(encodedKey)));
    }

    /**
     * Returns a short representation of a public key, intended to be compared by a human on both servers.
     */
    public static String fingerprint(PublicKey publicKey) {
        byte[] digest;
        try {
            digest = MessageDigest.getInstance(DIGEST_ALGORITHM).digest(publicKey.getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(DIGEST_ALGORITHM + " is not provided by the Java runtime", e);
        }
        String hex = HexFormat.of().formatHex(digest, 0, FINGERPRINT_BYTES);
        StringBuilder fingerprint = new StringBuilder();
        for (int i = 0; i < hex.length(); i += FINGERPRINT_GROUP_LENGTH) {
            if (i > 0) {
                fingerprint.append('-');
            }
            fingerprint.append(hex, i, i + FINGERPRINT_GROUP_LENGTH);
        }
        return fingerprint.toString();
    }

    public static String newNonce() {
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        return Base64.getEncoder().encodeToString(nonce);
    }

    public static String sign(PrivateKey privateKey, String nonce) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(KEY_ALGORITHM);
        signature.initSign(privateKey);
        signature.update(SIGNATURE_CONTEXT);
        signature.update(decodeNonce(nonce));
        return Base64.getEncoder().encodeToString(signature.sign());
    }

    public static boolean verify(PublicKey publicKey, String nonce, String encodedSignature) {
        try {
            Signature signature = Signature.getInstance(KEY_ALGORITHM);
            signature.initVerify(publicKey);
            signature.update(SIGNATURE_CONTEXT);
            signature.update(decodeNonce(nonce));
            return signature.verify(decode(encodedSignature));
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static byte[] decodeNonce(String nonce) throws GeneralSecurityException {
        byte[] decoded = decode(nonce);
        if (decoded.length != NONCE_BYTES) {
            throw new GeneralSecurityException("Unexpected nonce length");
        }
        return decoded;
    }

    private static byte[] decode(String encoded) throws InvalidKeySpecException {
        try {
            return Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new InvalidKeySpecException("Invalid Base64 encoding", e);
        }
    }
}
