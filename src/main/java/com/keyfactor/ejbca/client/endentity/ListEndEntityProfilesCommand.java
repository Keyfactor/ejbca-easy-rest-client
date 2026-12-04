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
package com.keyfactor.ejbca.client.endentity;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Lists the end entity profiles the administrator may create end entities with, through
 * /v2/endentity/profiles/authorized.
 */
public class ListEndEntityProfilesCommand extends EndEntityCommandBase {

	private static final Logger log = Logger.getLogger(ListEndEntityProfilesCommand.class);

	{
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final RestResponse response;
		try {
			response = get(V2_PATH + "/profiles/authorized");
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		try {
			// The member name is EJBCA's spelling, from getEndEntitieProfiles()
			final JsonElement profiles = response.getBodyAsJsonObject().get("end_entitie_profiles");
			int count = 0;
			if (profiles != null && profiles.isJsonArray()) {
				for (final JsonElement element : profiles.getAsJsonArray()) {
					final JsonObject profile = element.getAsJsonObject();
					final String description = JsonUtil.getString(profile, "description");
					log.info(JsonUtil.getString(profile, "name") + " (ID " + JsonUtil.getString(profile, "id") + ")"
							+ (StringUtils.isBlank(description) ? "" : ": " + description));
					count++;
				}
			}
			log.info(count + " end entity profile(s).");
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "profiles";
	}

	@Override
	public String getCommandDescription() {
		return "List the end entity profiles you may create end entities with.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Prints the name, ID and description of each profile. Add --json for EJBCA's "
				+ "raw response. Requires EJBCA Enterprise.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
