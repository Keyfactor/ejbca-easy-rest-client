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

import java.nio.charset.StandardCharsets;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;

/**
 * A response from the EJBCA REST API, read in full so the connection can be closed before the command handles it.
 * The body is kept as bytes, so binary responses such as a DER certificate or a configdump zip stay intact; use
 * {@link #getBody()} for JSON and other text responses.
 */
public final class RestResponse {

	private final int statusCode;
	private final byte[] body;

	/**
	 * @param statusCode the HTTP status code
	 * @param body the response body, or null if there was none
	 */
	public RestResponse(final int statusCode, final byte[] body) {
		this.statusCode = statusCode;
		this.body = body == null ? new byte[0] : body.clone();
	}

	/**
	 * Creates a response with a text body, encoded as UTF-8.
	 *
	 * @param statusCode the HTTP status code
	 * @param body the response body, or null if there was none
	 */
	public RestResponse(final int statusCode, final String body) {
		this(statusCode, body == null ? null : body.getBytes(StandardCharsets.UTF_8));
	}

	public int getStatusCode() {
		return statusCode;
	}

	/** @return the response body decoded as UTF-8, or an empty string if there was none */
	public String getBody() {
		return new String(body, StandardCharsets.UTF_8);
	}

	/** @return a copy of the raw response body, empty if there was none */
	public byte[] getBodyBytes() {
		return body.clone();
	}

	/** @return true for any 2xx status code */
	public boolean isSuccess() {
		return statusCode >= 200 && statusCode < 300;
	}

	/**
	 * Parses the body as a JSON object.
	 *
	 * @throws JsonParseException if the body is not a JSON object
	 */
	public JsonObject getBodyAsJsonObject() {
		return JsonUtil.parseObject(getBody());
	}

	/**
	 * Returns the error message for a failed request. EJBCA reports errors as
	 * <code>{"error_code": 404, "error_message": "..."}</code>; if the body is not in that form (for example an HTML
	 * error page from a proxy), the body itself is returned.
	 */
	public String getErrorMessage() {
		try {
			final String message = JsonUtil.getString(getBodyAsJsonObject(), "error_message");
			if (message != null) {
				return message;
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			// Not an EJBCA error object, fall back to the raw body
		}
		return getBody().trim();
	}
}
