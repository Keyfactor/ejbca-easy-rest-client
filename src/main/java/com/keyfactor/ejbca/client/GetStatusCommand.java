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

import java.util.List;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

/**
 * A CLI command for retrieving the status of one of the EJBCA REST API resources.
 */
public class GetStatusCommand extends ErceRestCommandBase {

	private static final Logger log = Logger.getLogger(GetStatusCommand.class);

	private static final String RESOURCE_ARG = "--resource";

	/** The resource whose status was checked before {@value #RESOURCE_ARG} was added. */
	static final String DEFAULT_RESOURCE = "v2/certificate";

	/**
	 * Every REST resource that has a status endpoint. Which of them are deployed depends on the EJBCA edition and
	 * which REST resources are enabled.
	 */
	static final List<String> RESOURCES = List.of(
			"v1/acme",
			"v1/approval",
			"v1/ca",
			"v1/ca_management",
			"v1/certificate",
			"v2/certificate",
			"v1/coap",
			"v1/configdump",
			"v1/cryptotoken",
			"v1/endentity",
			"v2/endentity",
			"v1/ssh");

	{
		registerParameter(new Parameter(RESOURCE_ARG, "resource", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "The REST resource to check, one of: " + String.join(", ", RESOURCES)
						+ ". Optional, " + DEFAULT_RESOURCE + " is used if left out."));
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final String resource = parameters.containsKey(RESOURCE_ARG) ? parameters.get(RESOURCE_ARG) : DEFAULT_RESOURCE;
		if (!RESOURCES.contains(resource)) {
			log.error("Unknown resource '" + resource + "'. Use one of: " + String.join(", ", RESOURCES) + ".");
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			// The resource names are fixed path segments, so they need no encoding
			response = get("/" + resource + "/status");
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
			final JsonObject status = response.getBodyAsJsonObject();
			log.info("Status of the " + resource + " REST resource: " + JsonUtil.getString(status, "status"));
			log.info("REST resource version: " + JsonUtil.getString(status, "version"));
			log.info("Current version of EJBCA is: " + JsonUtil.getString(status, "revision"));
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			log.error("Could not read the status response: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "status";
	}

	@Override
	public String getCommandDescription() {
		return "Get the status, REST resource version and EJBCA version of a REST resource.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " A non-zero exit code means the resource is not available, for example "
				+ "because it is disabled or not part of this EJBCA edition.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

}
