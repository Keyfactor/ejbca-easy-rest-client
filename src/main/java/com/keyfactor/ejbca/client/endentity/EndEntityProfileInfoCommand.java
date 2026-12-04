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

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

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
 * Shows what an end entity profile allows, through /v2/endentity/profile/{endentity_profile_name}.
 */
public class EndEntityProfileInfoCommand extends EndEntityCommandBase {

	private static final Logger log = Logger.getLogger(EndEntityProfileInfoCommand.class);

	private static final String NAME_ARG = "--name";

	{
		registerMandatoryArgument(NAME_ARG, "End Entity Profile Name", "Name of the end entity profile.");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String name = parameters.get(NAME_ARG);
		if (StringUtils.isBlank(name)) {
			log.error(NAME_ARG + " can not be blank.");
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = get(V2_PATH + "/profile/" + encodePathSegment(name));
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
			final JsonObject profile = response.getBodyAsJsonObject();
			log.info("End entity profile: "
					+ Objects.toString(JsonUtil.getString(profile, "end_entity_profile_name"), name));
			log.info("Available CAs: " + join(profile, "available_cas"));
			log.info("Available certificate profiles: " + join(profile, "available_certificate_profiles"));
			log.info("Subject DN fields: " + join(profile, "subject_distinguished_name_fields"));
			log.info("Subject alternative name fields: " + join(profile, "subject_alternative_name_fields"));
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/** @return the strings in an array member, comma separated and without nulls, or "-" if it is missing or empty */
	private static String join(final JsonObject json, final String memberName) {
		final JsonElement element = json.get(memberName);
		final List<String> values = new ArrayList<>();
		if (element != null && element.isJsonArray()) {
			for (final JsonElement value : element.getAsJsonArray()) {
				if (!value.isJsonNull()) {
					values.add(value.getAsString());
				}
			}
		}
		return values.isEmpty() ? "-" : String.join(", ", values);
	}

	@Override
	public String getMainCommand() {
		return "profile";
	}

	@Override
	public String getCommandDescription() {
		return "Show the CAs, certificate profiles and subject fields an end entity profile allows.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Add --json for EJBCA's raw response. Requires EJBCA Enterprise.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
