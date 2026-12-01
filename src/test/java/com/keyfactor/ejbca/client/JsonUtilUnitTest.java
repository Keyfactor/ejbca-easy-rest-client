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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;

/**
 * Unit tests for {@link JsonUtil}.
 */
public class JsonUtilUnitTest {

	@Test
	public void parsesResponseMembers() {
		final JsonObject json = JsonUtil.parseObject(
				"{\"status\":\"OK\",\"count\":42,\"all_success\":true,\"crl\":\"ab/c+=\"}");
		assertEquals("OK", JsonUtil.getString(json, "status"));
		assertEquals(42L, JsonUtil.getLong(json, "count"));
        assertEquals(Boolean.TRUE, JsonUtil.getBoolean(json, "all_success"));
		assertEquals("ab/c+=", JsonUtil.getString(json, "crl"));
	}

	@Test
	public void missingAndNullMembersAreNull() {
		final JsonObject json = JsonUtil.parseObject("{\"revision\":null}");
		assertNull(JsonUtil.getString(json, "revision"));
		assertNull(JsonUtil.getString(json, "version"));
		assertNull(JsonUtil.getLong(json, "count"));
		assertNull(JsonUtil.getBoolean(json, "all_success"));
	}

	@Test
	public void rejectsInvalidJson() {
		assertThrows(JsonParseException.class, () -> JsonUtil.parseObject("{\"status\":"));
	}

	@Test
	public void rejectsNonObjects() {
		assertThrows(JsonParseException.class, () -> JsonUtil.parseObject("[1, 2]"));
		assertThrows(JsonParseException.class, () -> JsonUtil.parseObject(""));
	}

	@Test
	public void payloadIsNotHtmlEscaped() {
		// PEM requests contain characters that Gson escapes by default when using Gson.toJson
		final JsonObject param = new JsonObject();
		param.addProperty("certificate_request", "-----BEGIN CERTIFICATE REQUEST-----\nab/c+==\n");
		assertEquals("{\"certificate_request\":\"-----BEGIN CERTIFICATE REQUEST-----\\nab/c+==\\n\"}", param.toString());
	}
}
