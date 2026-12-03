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
package com.keyfactor.ejbca.client.ca.management;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.stream.Stream;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;
import com.keyfactor.util.CertTools;

/**
 * Tests {@link GenerateCsrCommand} against a local HTTPS server.
 */
public class GenerateCsrCommandUnitTest extends CertificateCommandUnitTestBase {

	/** Stands in for the CSR; the command writes the response without parsing it. */
	private static final byte[] CSR = "not a real CSR".getBytes(StandardCharsets.UTF_8);

	@Test
	public void derRequestIsWrittenToDestination() throws Exception {
		server.respondWith(200, CSR);
		final Path destination = newDirectory();
		assertEquals(CommandResult.SUCCESS, generateCsr(destination, "--keypair", "signKey"));
		assertEquals("PUT", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/ca/" + ENCODED_ISSUER_DN + "/generatecsr", server.getLastRawPath());
		final JsonObject expected = new JsonObject();
		expected.addProperty("key_pair", "signKey");
		expected.addProperty("response_format", "DER");
		assertEquals(expected, lastRequest());
		assertArrayEquals(CSR, Files.readAllBytes(destination.resolve(ISSUER_DN + "_csr.der")));
	}

	@Test
	public void formatAndGenerateNewAreCaseInsensitive() throws Exception {
		server.respondWith(200, CSR);
		final Path destination = newDirectory();
		assertEquals(CommandResult.SUCCESS,
				generateCsr(destination, "--keypair", "generate_new", "--format", "pem"));
		assertEquals("PEM", lastRequest().get("response_format").getAsString());
		assertEquals(GenerateCsrCommand.GENERATE_NEW, lastRequest().get("key_pair").getAsString());
		assertArrayEquals(CSR, Files.readAllBytes(destination.resolve(ISSUER_DN + "_csr.pem")));
	}

	@Test
	public void chainIsSentAsOnePemCertificatePerEntry() throws Exception {
		server.respondWith(200, CSR);
		final X509Certificate first = createCertificate("CN=Example Sub CA,O=Example,C=SE", BigInteger.valueOf(1));
		final X509Certificate second = createCertificate("CN=Example Root CA,O=Example,C=SE", BigInteger.valueOf(2));
		final String chainFile = writeFile("chain.pem", toPem(first) + toPem(second));
		assertEquals(CommandResult.SUCCESS, generateCsr(newDirectory(), "--keypair", "signKey", "--chain", chainFile));
		final JsonArray chain = lastRequest().getAsJsonArray("certificate_chain");
		assertEquals(2, chain.size());
		// Parsed the way EJBCA parses each entry
		assertEquals(first, CertTools.getCertfromByteArray(
				chain.get(0).getAsString().getBytes(StandardCharsets.UTF_8), X509Certificate.class));
		assertEquals(second, CertTools.getCertfromByteArray(
				chain.get(1).getAsString().getBytes(StandardCharsets.UTF_8), X509Certificate.class));
	}

	@Test
	public void invalidFormatOrChainIsRejectedWithoutARequest() throws Exception {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE,
				generateCsr(newDirectory(), "--keypair", "signKey", "--format", "XML"));
		assertEquals(CommandResult.CLI_FAILURE, generateCsr(newDirectory(), "--keypair", "signKey", "--chain",
				writeFile("chain.pem", "no certificates here")));
		// A directory used to give a stack trace, from CertTools.getCertsFromPEM
		assertEquals(CommandResult.CLI_FAILURE,
				generateCsr(newDirectory(), "--keypair", "signKey", "--chain", newDirectory().toString()));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void keyPairIsMandatory() throws Exception {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, generateCsr(newDirectory()));
		assertEquals(CommandResult.CLI_FAILURE, run(new GenerateCsrCommand(), "--issuerdn", " ", "--keypair", "signKey",
				"--destination", newDirectory().toString()));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void errorGivesFailureAndNoFile() throws Exception {
		server.respondWith(400,
				"{\"error_code\":400,\"error_message\":\"CA cryptotoken is offline or the key pair not found.\"}");
		final Path destination = newDirectory();
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, generateCsr(destination, "--keypair", "missingKey"));
		try (Stream<Path> files = Files.list(destination)) {
			assertFalse(files.findAny().isPresent());
		}
	}

	private static CommandResult generateCsr(final Path destination, final String... arguments) {
		final String[] all = new String[arguments.length + 4];
		all[0] = "--issuerdn";
		all[1] = ISSUER_DN;
		all[2] = "--destination";
		all[3] = destination.toString();
		System.arraycopy(arguments, 0, all, 4, arguments.length);
		return run(new GenerateCsrCommand(), all);
	}
}
