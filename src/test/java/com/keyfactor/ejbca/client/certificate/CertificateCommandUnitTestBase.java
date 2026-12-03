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
package com.keyfactor.ejbca.client.certificate;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.LocalRestServer;
import com.keyfactor.util.CertTools;

/**
 * Shared setup for the tests of the <code>certificate</code> commands: a local HTTPS server that stands in for EJBCA,
 * and test certificates. The <code>ca</code>, <code>system</code> and <code>approval</code> command tests use it as
 * well, so changes here affect them too.
 */
public abstract class CertificateCommandUnitTestBase {

	protected static final String ISSUER_DN = "CN=Example CA,O=Example,C=SE";
	protected static final String ENCODED_ISSUER_DN = "CN%3DExample%20CA%2CO%3DExample%2CC%3DSE";

	@TempDir
	static Path tempDir;

	protected static LocalRestServer server;

	@BeforeAll
	public static void startServer() throws Exception {
		server = new LocalRestServer(tempDir);
	}

	@AfterAll
	public static void stopServer() {
		if (server != null) {
			server.close();
		}
	}

	/**
	 * Runs a command with the authentication and TLS options for the local server.
	 */
	protected static CommandResult run(final ErceRestCommandBase command, final String... arguments) {
		final List<String> allArguments = new ArrayList<>(Arrays.asList("--authkeystore", server.getClientKeystore(),
				"--authkeystorepass", LocalRestServer.PASSWORD, "--hostname", server.getHostname(),
				"--trust-authkeystore-chain"));
		allArguments.addAll(Arrays.asList(arguments));
		return command.execute(allArguments.toArray(new String[0]));
	}

	/** @return the body of the last request, parsed as a JSON object */
	protected static JsonObject lastRequest() {
		return JsonUtil.parseObject(server.getLastBody());
	}

	/** @return a new, empty directory */
	protected static Path newDirectory() throws IOException {
		return Files.createTempDirectory(tempDir, "out");
	}

	/** Writes a text file in a new directory and returns its path. */
	protected static String writeFile(final String name, final String content) throws IOException {
		return Files.writeString(newDirectory().resolve(name), content, StandardCharsets.UTF_8).toString();
	}

	/** Creates a self-signed end entity certificate issued by {@value #ISSUER_DN}. */
	protected static X509Certificate createCertificate(final String subjectDn, final BigInteger serialNumber)
			throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		final KeyPair keys = generator.generateKeyPair();
		final long now = System.currentTimeMillis();
		return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(new X500Name(ISSUER_DN),
				serialNumber, new Date(now - 60_000L), new Date(now + 24L * 60 * 60 * 1000), new X500Name(subjectDn),
				keys.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));
	}

	protected static String toBase64(final X509Certificate certificate) throws CertificateEncodingException {
		return Base64.getEncoder().encodeToString(certificate.getEncoded());
	}

	protected static String toPem(final X509Certificate certificate) throws CertificateEncodingException {
		return CertTools.getPemFromCertificate(certificate);
	}
}
