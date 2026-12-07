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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

import org.apache.log4j.Logger;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

import com.keyfactor.util.crypto.algorithm.AlgorithmConstants;
import com.keyfactor.util.crypto.algorithm.AlgorithmTools;
import com.keyfactor.util.keys.KeyStoreCipher;
import com.keyfactor.util.keys.KeyTools;

/**
 * A CLI command which invokes the "pkcs10enroll" REST command
 *
 */
public class EnrollGenKeysCommand extends EnrollCommandBase {

	private static final String KEYALG_ARG = "--keyalg";
	private static final String KEYSPEC_ARG = "--keyspec";

	private static final Set<String> RSA_KEY_SIZES = new LinkedHashSet<>(
			Arrays.asList("1024", "1536", "2048", "3072", "4096", "6144", "8192"));
	private static final Set<String> EC_CURVES = AlgorithmTools.getNamedEcCurvesMap().keySet();
	/** SLH-DSA (FIPS 205) parameter sets. Each is a key algorithm of its own, so no key spec is needed. */
	static final Set<String> SLHDSA_ALGORITHMS = new LinkedHashSet<>(Arrays.asList(
			AlgorithmConstants.KEYALGORITHM_SLHDSA_SHA2_128S, AlgorithmConstants.KEYALGORITHM_SLHDSA_SHAKE_128S,
			AlgorithmConstants.KEYALGORITHM_SLHDSA_SHA2_128F, AlgorithmConstants.KEYALGORITHM_SLHDSA_SHAKE_128F,
			AlgorithmConstants.KEYALGORITHM_SLHDSA_SHA2_192S, AlgorithmConstants.KEYALGORITHM_SLHDSA_SHAKE_192S,
			AlgorithmConstants.KEYALGORITHM_SLHDSA_SHA2_192F, AlgorithmConstants.KEYALGORITHM_SLHDSA_SHAKE_192F,
			AlgorithmConstants.KEYALGORITHM_SLHDSA_SHA2_256S, AlgorithmConstants.KEYALGORITHM_SLHDSA_SHAKE_256S,
			AlgorithmConstants.KEYALGORITHM_SLHDSA_SHA2_256F, AlgorithmConstants.KEYALGORITHM_SLHDSA_SHAKE_256F));

	private PublicKey publicKey;
	private PrivateKey privateKey;

	{
		registerParameter(new Parameter(KEYALG_ARG, "cipher", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"Cipher must be one of [ " 	+ AlgorithmConstants.KEYALGORITHM_RSA + ", " 
											+ AlgorithmConstants.KEYALGORITHM_EC + ", "
											+ AlgorithmConstants.KEYALGORITHM_ED25519 + ", "
											+ AlgorithmConstants.KEYALGORITHM_ED448 + ", "
											+ AlgorithmConstants.KEYALGORITHM_MLDSA44 + ", "
											+ AlgorithmConstants.KEYALGORITHM_MLDSA65 + ", "
											+ AlgorithmConstants.KEYALGORITHM_MLDSA87 + ", "
											+ String.join(", ", SLHDSA_ALGORITHMS)
											+ " ]"));
		StringBuilder ecCurvesFormatted = new StringBuilder();
		ecCurvesFormatted.append("[");
		for (String curveName : EC_CURVES) {
			ecCurvesFormatted.append(" ").append(curveName).append(",");
		}
		ecCurvesFormatted.deleteCharAt(ecCurvesFormatted.lastIndexOf(","));
		ecCurvesFormatted.append(" ]");
		registerParameter(new Parameter(KEYSPEC_ARG, "Key Specification", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"Key Specification.\n If cipher was RSA, must be one of [ 1024, 1536, 2048, 3072, 4096, 6144, 8192 ].\n If cipher was EC, must be one of "
						+ ecCurvesFormatted + ". Should be omitted for Ed25519, Ed448, ML-DSA and SLH-DSA."));
	}

	private static final Logger log = Logger.getLogger(EnrollGenKeysCommand.class);

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		Security.addProvider(new BouncyCastleProvider());
		final String keySpec = parameters.get(KEYSPEC_ARG);
		String keyAlg = parameters.get(KEYALG_ARG);

		switch (keyAlg.toUpperCase()) {
		case "RSA":
			keyAlg = AlgorithmConstants.KEYALGORITHM_RSA;
			if (!RSA_KEY_SIZES.contains(keySpec)) {
				log.error("Key size " + keySpec + " is invalid for RSA Keys.");
				return CommandResult.CLI_FAILURE;
			}
			break;
		case "EC":
		case "ECDSA":
			keyAlg = AlgorithmConstants.KEYALGORITHM_EC;
			if (!EC_CURVES.contains(keySpec)) {
				log.error(keySpec + " is not a known EC curve.");
				return CommandResult.CLI_FAILURE;
			}
			break;
		case "ED25519":
			keyAlg = AlgorithmConstants.KEYALGORITHM_ED25519;
			break;
		case "ED448":
			keyAlg = AlgorithmConstants.KEYALGORITHM_ED448;
			break;
		case AlgorithmConstants.KEYALGORITHM_MLDSA44:
			keyAlg = AlgorithmConstants.KEYALGORITHM_MLDSA44;
			break;
		case AlgorithmConstants.KEYALGORITHM_MLDSA65:
			keyAlg = AlgorithmConstants.KEYALGORITHM_MLDSA65;
			break;
		case AlgorithmConstants.KEYALGORITHM_MLDSA87:
			keyAlg = AlgorithmConstants.KEYALGORITHM_MLDSA87;
			break;
		default:
			if (SLHDSA_ALGORITHMS.contains(keyAlg.toUpperCase())) {
				keyAlg = keyAlg.toUpperCase();
				break;
			}
			log.error("Key Algorithm " + keyAlg + " was unknown.");
			return CommandResult.CLI_FAILURE;
		}
		KeyPair keyPair;
		try {
			keyPair = KeyTools.genKeys(keySpec, keyAlg);
		} catch (InvalidAlgorithmParameterException e) {
			log.error("Caught invalid parameter exception: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}
		this.privateKey = keyPair.getPrivate();
		this.publicKey = keyPair.getPublic();
		CommandResult result = super.execute(parameters);
		if (isApprovalPending()) {
			// The certificate that 'certificate finalize' returns is for this key pair, so the key must be kept
			final CommandResult keyResult = writePrivateKey();
			this.privateKey = null;
			return keyResult == CommandResult.SUCCESS ? result : keyResult;
		}
		if (getCertificate() == null) {
			// No certificate was issued, so there is nothing to put in a keystore
			this.privateKey = null;
			return result;
		}
		// From here on a certificate was issued, so the keystore is written even if the result is a failure, such as
		// a certificate file that could not be written: the private key must not be lost
		// Build a PKCS#12 that we can write to disk
		byte[] encodedKeystore;
		try {
			KeyStore pkcs12 = createP12(getUsername(), this.privateKey, getCertificate(), getPassword());
			this.privateKey = null;
			ByteArrayOutputStream baos = new ByteArrayOutputStream();
			pkcs12.store(baos, getPassword().toCharArray());
			encodedKeystore = baos.toByteArray();
		} catch (CertificateException | NoSuchAlgorithmException | InvalidKeySpecException | KeyStoreException
				| IOException e) {
			log.error("Could not generate PKCS#12 keystore.", e);
			return CommandResult.FUNCTIONAL_FAILURE;
		}

		final File p12File = new File(getDestination(), getUsername() + ".p12");
		try {
			// Owner-only, since it holds the private key
			writeSecretFile(p12File.toPath(), encodedKeystore);
		} catch (IOException e) {
			log.error("Could not write the PKCS#12 to '" + p12File.getAbsolutePath() + "': " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		log.info("PKCS#12 written to '" + p12File.getAbsolutePath() + "'");

		return result;
	}

	/**
	 * Writes the generated private key as an unencrypted PKCS#8 PEM file, readable only by its owner, for an
	 * enrollment that is waiting for approval: there is no certificate yet to build a PKCS#12 with.
	 */
	private CommandResult writePrivateKey() {
		final File keyFile = new File(getDestination(), getUsername() + "-key.pem");
		try {
			final StringWriter pem = new StringWriter();
			try (JcaPEMWriter writer = new JcaPEMWriter(pem)) {
				writer.writeObject(new JcaPKCS8Generator(this.privateKey, null));
			}
			writeSecretFile(keyFile.toPath(), pem.toString().getBytes(StandardCharsets.US_ASCII));
		} catch (IOException e) {
			log.error("Could not write the private key to '" + keyFile.getAbsolutePath() + "': " + e.getMessage()
					+ ". The key is lost, so a certificate from this approval request can not be used.");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		log.info("The private key for the request was written, unencrypted, to '" + keyFile.getAbsolutePath()
				+ "'. Keep it: the certificate from 'certificate finalize' belongs to this key.");
		return CommandResult.SUCCESS;
	}

	static KeyStore createP12(final String alias, final PrivateKey privateKey,
			final X509Certificate certificate, final String keystorePassword)
			throws CertificateException, NoSuchAlgorithmException, InvalidKeySpecException {

        return KeyTools.createP12(alias, privateKey, certificate, (X509Certificate) null, KeyStoreCipher.PKCS12_AES256_AES128);
		
	}

	@Override
	public String getMainCommand() {
		return "genkeys";
	}

	@Override
	public String getCommandDescription() {
		return "Command for enrolling to EJBCA, creating a keypair into the directory specified by the "
				+ DESTINATION_ARG + " flag (or the PWD if none specified)";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription();
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

	@Override
	protected PKCS10CertificationRequest getCsr(final X500Name userdn, final String subjectAltName) throws IOException {
		return generateCertificateRequest(userdn, subjectAltName, publicKey, privateKey);
	}

}
