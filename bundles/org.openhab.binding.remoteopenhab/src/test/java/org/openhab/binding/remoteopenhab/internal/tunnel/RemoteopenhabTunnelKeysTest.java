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

import static org.junit.jupiter.api.Assertions.*;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Base64;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;

/**
 * Tests for {@link RemoteopenhabTunnelKeys}.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabTunnelKeysTest {

    private final KeyPair keyPair = RemoteopenhabTunnelKeys.generateKeyPair();

    @Test
    public void keysSurviveEncoding() throws GeneralSecurityException {
        PublicKey publicKey = RemoteopenhabTunnelKeys
                .decodePublicKey(RemoteopenhabTunnelKeys.encode(keyPair.getPublic()));
        assertEquals(keyPair.getPublic(), publicKey);

        String nonce = RemoteopenhabTunnelKeys.newNonce();
        String signature = RemoteopenhabTunnelKeys.sign(
                RemoteopenhabTunnelKeys.decodePrivateKey(RemoteopenhabTunnelKeys.encode(keyPair.getPrivate())), nonce);
        assertTrue(RemoteopenhabTunnelKeys.verify(publicKey, nonce, signature));
    }

    @Test
    public void invalidEncodedKeysAreRejected() {
        assertThrows(GeneralSecurityException.class, () -> RemoteopenhabTunnelKeys.decodePublicKey(""));
        assertThrows(GeneralSecurityException.class, () -> RemoteopenhabTunnelKeys.decodePublicKey("not base64 !"));
        assertThrows(GeneralSecurityException.class, () -> RemoteopenhabTunnelKeys
                .decodePublicKey(Base64.getEncoder().encodeToString(new byte[] { 1, 2, 3 })));
        // A private key is not accepted where a public key is expected
        assertThrows(GeneralSecurityException.class,
                () -> RemoteopenhabTunnelKeys.decodePublicKey(RemoteopenhabTunnelKeys.encode(keyPair.getPrivate())));
    }

    @Test
    public void signatureIsBoundToKeyAndNonce() throws GeneralSecurityException {
        String nonce = RemoteopenhabTunnelKeys.newNonce();
        String signature = RemoteopenhabTunnelKeys.sign(keyPair.getPrivate(), nonce);

        assertTrue(RemoteopenhabTunnelKeys.verify(keyPair.getPublic(), nonce, signature));
        assertFalse(RemoteopenhabTunnelKeys.verify(RemoteopenhabTunnelKeys.generateKeyPair().getPublic(), nonce,
                signature));
        assertFalse(RemoteopenhabTunnelKeys.verify(keyPair.getPublic(), RemoteopenhabTunnelKeys.newNonce(), signature));
    }

    @Test
    public void malformedSignatureOrNonceDoesNotVerify() throws GeneralSecurityException {
        String nonce = RemoteopenhabTunnelKeys.newNonce();
        String signature = RemoteopenhabTunnelKeys.sign(keyPair.getPrivate(), nonce);

        assertFalse(RemoteopenhabTunnelKeys.verify(keyPair.getPublic(), nonce, ""));
        assertFalse(RemoteopenhabTunnelKeys.verify(keyPair.getPublic(), nonce, "not base64 !"));
        assertFalse(RemoteopenhabTunnelKeys.verify(keyPair.getPublic(), "not base64 !", signature));
    }

    @Test
    public void nonceOfUnexpectedLengthIsNotSigned() {
        String shortNonce = Base64.getEncoder().encodeToString(new byte[RemoteopenhabTunnelKeys.NONCE_BYTES - 1]);
        assertThrows(GeneralSecurityException.class,
                () -> RemoteopenhabTunnelKeys.sign(keyPair.getPrivate(), shortNonce));
    }

    @Test
    public void fingerprintIsStableAndSpecificToTheKey() {
        String fingerprint = RemoteopenhabTunnelKeys.fingerprint(keyPair.getPublic());

        assertTrue(fingerprint.matches("[0-9a-f]{4}(-[0-9a-f]{4}){7}"), fingerprint);
        assertEquals(fingerprint, RemoteopenhabTunnelKeys.fingerprint(keyPair.getPublic()));
        assertNotEquals(fingerprint,
                RemoteopenhabTunnelKeys.fingerprint(RemoteopenhabTunnelKeys.generateKeyPair().getPublic()));
    }

    @Test
    public void noncesAreUnique() {
        assertNotEquals(RemoteopenhabTunnelKeys.newNonce(), RemoteopenhabTunnelKeys.newNonce());
    }
}
