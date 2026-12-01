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

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

/**
 * Helpers for reading EJBCA REST API JSON responses with Gson.
 * <p>
 * The getters return <code>null</code> for a missing or JSON <code>null</code> member, so callers
 * can treat an absent field the same way as before.
 */
public final class JsonUtil {

	private JsonUtil() {
	}

	/**
	 * Parses a JSON object.
	 *
	 * @param json the JSON text
	 * @return the parsed object
	 * @throws JsonParseException if the text is not valid JSON or is not a JSON object
	 */
	public static JsonObject parseObject(final String json) {
		final JsonElement element = JsonParser.parseString(json);
		if (!element.isJsonObject()) {
			throw new JsonParseException("Expected a JSON object");
		}
		return element.getAsJsonObject();
	}

	public static String getString(final JsonObject jsonObject, final String memberName) {
		final JsonElement element = jsonObject.get(memberName);
		return isNull(element) ? null : element.getAsString();
	}

	public static Long getLong(final JsonObject jsonObject, final String memberName) {
		final JsonElement element = jsonObject.get(memberName);
		return isNull(element) ? null : element.getAsLong();
	}

	public static Boolean getBoolean(final JsonObject jsonObject, final String memberName) {
		final JsonElement element = jsonObject.get(memberName);
		return isNull(element) ? null : element.getAsBoolean();
	}

	private static boolean isNull(final JsonElement element) {
		return element == null || element.isJsonNull();
	}
}
