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
package com.keyfactor.ejbca.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

public class RestResponseUnitTest {

	@ParameterizedTest
	@ValueSource(ints = { 200, 201, 202, 204, 299 })
	public void twoHundredRangeIsSuccess(final int statusCode) {
		assertTrue(new RestResponse(statusCode, "").isSuccess());
	}

	@ParameterizedTest
	@ValueSource(ints = { 199, 300, 302, 400, 403, 404, 409, 500, 503 })
	public void otherStatusCodesAreNotSuccess(final int statusCode) {
		assertFalse(new RestResponse(statusCode, "").isSuccess());
	}

	@Test
	public void nullBodyIsEmpty() {
		assertEquals("", new RestResponse(204, (String) null).getBody());
		assertArrayEquals(new byte[0], new RestResponse(204, (byte[]) null).getBodyBytes());
	}

	@Test
	public void textBodyIsUtf8() {
		final RestResponse response = new RestResponse(200, "Åäö");
		assertEquals("Åäö", response.getBody());
		assertArrayEquals("Åäö".getBytes(StandardCharsets.UTF_8), response.getBodyBytes());
	}

	@Test
	public void bodyBytesCanNotBeChangedFromOutside() {
		final byte[] body = { 1, 2, 3 };
		final RestResponse response = new RestResponse(200, body);
		body[0] = 9;
		response.getBodyBytes()[1] = 9;
		assertArrayEquals(new byte[] { 1, 2, 3 }, response.getBodyBytes());
	}

	@Test
	public void errorMessageIsReadFromEjbcaErrorObject() {
		final RestResponse response = new RestResponse(404,
				"{\"error_code\":404,\"error_message\":\"CA with name Example CA doesn't exist.\"}");
		assertEquals("CA with name Example CA doesn't exist.", response.getErrorMessage());
	}

	@Test
	public void errorMessageFallsBackToBodyForNonJson() {
		assertEquals("<html>Bad Gateway</html>", new RestResponse(502, "<html>Bad Gateway</html>\n").getErrorMessage());
	}

	@Test
	public void errorMessageFallsBackToBodyForJsonWithoutMessage() {
		assertEquals("{\"error_code\":500}", new RestResponse(500, "{\"error_code\":500}").getErrorMessage());
	}

	@Test
	public void errorMessageFallsBackToBodyForJsonArray() {
		assertEquals("[1,2]", new RestResponse(500, "[1,2]").getErrorMessage());
	}

	@Test
	public void errorMessageForEmptyBodyIsEmpty() {
		assertEquals("", new RestResponse(500, "").getErrorMessage());
	}
}
