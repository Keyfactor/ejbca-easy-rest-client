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

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Registers a new end entity, through POST /v1/endentity.
 */
public class AddEndEntityCommand extends EndEntityDataCommandBase {

	private static final Logger log = Logger.getLogger(AddEndEntityCommand.class);

	{
		registerEndEntityDataParameters();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		// EJBCA always creates the end entity as NEW, so no status is sent
		final JsonObject request = buildEndEntityData(parameters);
		if (request == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = post(V1_PATH, request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!isDone(response)) {
			return reportNotDone(response);
		}
		log.info("End entity " + parameters.get(USERNAME_ARG) + " added.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "add";
	}

	@Override
	public String getCommandDescription() {
		return "Add a new end entity.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " The end entity is created with status NEW, so it can enroll with "
				+ "'certificate enroll' or 'certificate enrollkeystore'. Fails if the username already exists. If adding "
				+ "end entities with this profile needs approval, prints the approval request ID; EJBCA adds the end "
				+ "entity once it is approved. Requires EJBCA Enterprise.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
