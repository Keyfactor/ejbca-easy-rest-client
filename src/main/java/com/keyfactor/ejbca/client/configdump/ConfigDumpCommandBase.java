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
package com.keyfactor.ejbca.client.configdump;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Base class for the commands under <code>configdump</code>, which call the v1 configdump REST resource. This
 * resource is only built in EJBCA Enterprise.
 */
public abstract class ConfigDumpCommandBase extends ErceRestCommandBase {

	/** Path of the configdump resource, relative to the REST API root. */
	protected static final String PATH = "/v1/configdump";
	/** Path of the zip export and import. */
	protected static final String ZIP_PATH = PATH + "/configdump.zip";

	/** Appended to the help text of every command. */
	protected static final String ENTERPRISE_HELP = " Requires EJBCA Enterprise.";

	/** The file extension of the files in an export directory, which hold JSON despite the name. */
	protected static final String FILE_EXTENSION = ".yaml";

	private static final String MAINCOMMAND = "configdump";

	@Override
	public String[] getCommandPath() {
		return new String[] { MAINCOMMAND };
	}

	/**
	 * Adds a query parameter to a path. Values are encoded with {@link #encodePathSegment(String)}, which also works
	 * for query values and encodes '+' as an uppercase %2B, which Undertow requires.
	 */
	protected static void appendQuery(final StringBuilder path, final String name, final String value) {
		path.append(path.indexOf("?") < 0 ? '?' : '&').append(name).append('=').append(encodePathSegment(value));
	}

	/** Adds <code>name=true</code> to a path when <code>set</code> is true. EJBCA's default for each is false. */
	protected static void appendFlag(final StringBuilder path, final String name, final boolean set) {
		if (set) {
			appendQuery(path, name, "true");
		}
	}

	/**
	 * Reads EJBCA's configdump result, <code>{"success": ..., "errors": [...], "warnings": [...]}</code>, from a
	 * response and logs the errors and warnings.
	 *
	 * @return true if the response holds such a result (logged), false if it does not
	 */
	protected boolean logConfigdumpResults(final RestResponse response) {
		final JsonObject results;
		try {
			results = response.getBodyAsJsonObject();
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			return false;
		}
		if (!results.has("success") && !results.has("errors")) {
			return false;
		}
		logEach(results.get("warnings"), false);
		logEach(results.get("errors"), true);
		return true;
	}

	/**
	 * @return true if EJBCA's configdump result in the response says the operation succeeded
	 */
	protected static boolean isConfigdumpSuccess(final RestResponse response) {
		try {
			return Boolean.TRUE.equals(JsonUtil.getBoolean(response.getBodyAsJsonObject(), "success"));
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException e) {
			return false;
		}
	}

	/**
	 * Reports a failed export or import: EJBCA's configdump errors if the response holds them, otherwise EJBCA's
	 * error message.
	 *
	 * @return {@link CommandResult#FUNCTIONAL_FAILURE}
	 */
	protected CommandResult reportConfigdumpFailure(final RestResponse response) {
		if (logConfigdumpResults(response)) {
			getLogger().error("EJBCA returned HTTP status " + response.getStatusCode() + ".");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return reportFailure(response);
	}

	private void logEach(final JsonElement messages, final boolean error) {
		if (messages == null || !messages.isJsonArray()) {
			return;
		}
		for (final JsonElement message : messages.getAsJsonArray()) {
			final String text = message.isJsonPrimitive() ? message.getAsString() : message.toString();
			if (error) {
				getLogger().error("Error: " + text);
			} else {
				getLogger().warn("Warning: " + text);
			}
		}
	}
}
