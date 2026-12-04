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
 * Sets the status and token type of an end entity, and optionally its password, through
 * /v1/endentity/{endentity_name}/setstatus.
 */
public class SetEndEntityStatusCommand extends EndEntityCommandBase {

	private static final Logger log = Logger.getLogger(SetEndEntityStatusCommand.class);

	{
		registerUsernameParameter();
		registerStatusParameter("New status of the end entity. Set it to NEW to let the end entity enroll again.");
		registerTokenParameter("Token type. Mandatory even when only the status changes, since EJBCA requires it.");
		registerEndEntityPasswordParameter("New enrollment password. Optional: the stored password is kept if left out.");
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String username = readUsername(parameters);
		if (username == null) {
			return CommandResult.CLI_FAILURE;
		}
		final String status = readChoice(parameters, STATUS_ARG, STATUSES);
		final String token = readChoice(parameters, TOKEN_ARG, TOKEN_TYPES);
		if (status == null || token == null) {
			return CommandResult.CLI_FAILURE;
		}
		final JsonObject request = new JsonObject();
		request.addProperty("status", status);
		request.addProperty("token", token);
		final String password = parameters.get(PASSWORD_ARG);
		if (password != null) {
			request.addProperty("password", password);
		}
		final RestResponse response;
		try {
			response = post(toEndEntityPath(username, "setstatus"), request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!isDone(response)) {
			return reportNotDone(response);
		}
		log.info("Status of end entity " + username + " set to " + status + ".");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "setstatus";
	}

	@Override
	public String getCommandDescription() {
		return "Set the status and token type of an end entity, and optionally its password.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " This is the usual way to let an end entity enroll again: set it to NEW, "
				+ "with a new password if needed. If the change needs approval, prints the approval request ID; EJBCA "
				+ "makes the change once it is approved. Requires EJBCA Enterprise.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
