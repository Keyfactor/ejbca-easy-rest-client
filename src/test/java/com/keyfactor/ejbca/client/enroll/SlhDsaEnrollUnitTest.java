/*************************************************************************
 *                                                                       *
 *  Keyfactor Community                                                  *
 *                                                                       *
 *  This software is free software; you can redistribute it and/or       *
 *  modify it under the terms of the GNU Lesser General Public           *
 *  License as published by the Free Software Foundation; either         *
 *  version 2.1 of the License, or any later version.                    *
 *                                                                       *
 *  See terms of license at gnu.org.                                     *
 *                                                                       *
 *************************************************************************/
package com.keyfactor.ejbca.client.enroll;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.stream.Stream;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import com.keyfactor.util.certificate.SimpleCertGenerator;
import com.keyfactor.util.crypto.algorithm.AlgorithmTools;
import com.keyfactor.util.keys.KeyTools;

/**
 * Verifies that the enrollment commands can handle every SLH-DSA parameter set: key generation, CSR signing,
 * reading PEM encoded keys (withkeys) and storing the key in a PKCS#12 (genkeys).
 */
public class SlhDsaEnrollUnitTest {

    private static final String PASSWORD = "foo123";

    @TempDir
    Path tempDir;

    @BeforeAll
    public static void installProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    static Stream<String> slhDsaAlgorithms() {
        return EnrollGenKeysCommand.SLHDSA_ALGORITHMS.stream();
    }

    @ParameterizedTest
    @MethodSource("slhDsaAlgorithms")
    public void csrIsSignedWithMatchingSlhDsaAlgorithm(final String keyAlgorithm) throws Exception {
        final KeyPair keyPair = KeyTools.genKeys(null, keyAlgorithm);
        final PKCS10CertificationRequest csr = EnrollCommandBase.generateCertificateRequest(
                new X500Name("CN=slhdsa.example.com"), "dnsName=slhdsa.example.com", keyPair.getPublic(), keyPair.getPrivate());
        assertNotNull(csr, "CSR could not be generated for " + keyAlgorithm);
        assertTrue(csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(csr.getSubjectPublicKeyInfo())), "CSR signature did not verify for " + keyAlgorithm);
        assertEquals(keyAlgorithm, AlgorithmTools.getKeyAlgorithm(keyPair.getPublic()), "Unexpected key algorithm");
    }

    @ParameterizedTest
    @MethodSource("slhDsaAlgorithms")
    public void pemEncodedKeyPairCanBeRead(final String keyAlgorithm) throws Exception {
        final KeyPair keyPair = KeyTools.genKeys(null, keyAlgorithm);
        final Path publicKeyFile = writePem(keyAlgorithm + "-pub.pem", keyPair.getPublic());
        final Path privateKeyFile = writePem(keyAlgorithm + "-priv.pem", keyPair.getPrivate());
        final PublicKey publicKey = EnrollWithKeypairCommand.readPublicKey(publicKeyFile.toString());
        final PrivateKey privateKey = EnrollWithKeypairCommand.readPrivateKey(privateKeyFile.toString());
        assertArrayEquals(keyPair.getPublic().getEncoded(), publicKey.getEncoded(), "Public key changed when read back");
        assertArrayEquals(keyPair.getPrivate().getEncoded(), privateKey.getEncoded(), "Private key changed when read back");
    }

    @ParameterizedTest
    @MethodSource("slhDsaAlgorithms")
    public void keyCanBeStoredInPkcs12(final String keyAlgorithm) throws Exception {
        final KeyPair keyPair = KeyTools.genKeys(null, keyAlgorithm);
        final X509Certificate certificate = SimpleCertGenerator.forTESTLeafCert()
                .setSubjectDn("CN=slhdsa.example.com")
                .setSelfSignKeyPair(keyPair)
                .setSignatureAlgorithm(AlgorithmTools.getSignatureAlgorithms(keyPair.getPublic()).get(0))
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .generateCertificate();
        final KeyStore pkcs12 = EnrollGenKeysCommand.createP12("slhdsa", keyPair.getPrivate(), certificate, PASSWORD);
        final ByteArrayOutputStream baos = new ByteArrayOutputStream();
        pkcs12.store(baos, PASSWORD.toCharArray());
        final KeyStore reloaded = KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME);
        reloaded.load(new ByteArrayInputStream(baos.toByteArray()), PASSWORD.toCharArray());
        final String alias = reloaded.aliases().nextElement();
        assertEquals("slhdsa", alias, "PKCS#12 alias should be the one given");
        assertArrayEquals(keyPair.getPrivate().getEncoded(), reloaded.getKey(alias, PASSWORD.toCharArray()).getEncoded(),
                "Private key changed in PKCS#12 round trip");
    }

    private Path writePem(final String filename, final Object object) throws IOException {
        final Path file = tempDir.resolve(filename);
        try (JcaPEMWriter writer = new JcaPEMWriter(new FileWriter(file.toFile()))) {
            writer.writeObject(object);
        }
        return file;
    }
}
