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
package com.keyfactor.ejbca.client.stress;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests the exit codes of the <code>stress</code> and <code>ocspstress</code> commands: a run where no request
 * succeeded must not exit with 0.
 */
public class StressTestExitCodeUnitTest extends CertificateCommandUnitTestBase {

	private static final String[] ISSUANCE = { "--ca", "ServerCA", "--endentityprofile", "Server",
			"--certificateprofile", "Server", "--threads", "1", "--certs", "2", "--progressinterval", "0" };

	@Test
	public void issuanceThatSucceedsIsASuccess() throws Exception {
		server.respondWith(201, "{\"certificate\":\"" + toBase64(createCertificate("CN=stress.example.com",
				BigInteger.TEN)) + "\"}");
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.SUCCESS, run(new X509StressTestCommand(), ISSUANCE));
		assertEquals(requests + 2, server.getRequestCount());
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/pkcs10enroll", server.getLastRawPath());
	}

	@Test
	public void issuanceWhereEveryRequestFailsIsAFunctionalFailure() {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"General failure.\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new X509StressTestCommand(), ISSUANCE));
	}

	@Test
	public void bulkRevocationThatSucceedsIsASuccess() throws Exception {
		server.respondWith(200, "{\"revoked\":true}");
		assertEquals(CommandResult.SUCCESS, run(new X509StressTestCommand(), "--threads", "1", "--progressinterval",
				"0", "--revokefile", writeFile("certs.txt", "1A2B|" + ISSUER_DN + "\n")));
		assertEquals("PUT", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/" + ENCODED_ISSUER_DN + "/1A2B/revoke",
				server.getLastRawPath());
	}

	@Test
	public void bulkRevocationWhereEveryRevocationFailsIsAFunctionalFailure() throws Exception {
		server.respondWith(422, "{\"error_code\":422,\"error_message\":\"Back dated revocation not allowed\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new X509StressTestCommand(), "--threads", "1",
				"--progressinterval", "0", "--revokefile", writeFile("certs.txt", "1A2B|" + ISSUER_DN + "\n")));
	}

	@Test
	public void ocspStressWhereEveryRequestFailsIsAFunctionalFailure() throws Exception {
		// The local server does not answer with an OCSP response, so every request fails
		final String caCertificate = writeFile("ca.pem", toPem(createCertificate(ISSUER_DN, BigInteger.ONE)));
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, new OcspStressTestCommand().execute("--ocspurl",
				"http://" + server.getHostname() + "/ejbca/publicweb/status/ocsp", "--ocspsnfile",
				writeFile("serials.txt", "1A2B\n"), "--cacertfile", caCertificate, "--threads", "1", "--waittime", "200",
				"--duration", "1", "--progressinterval", "0"));
	}
}
