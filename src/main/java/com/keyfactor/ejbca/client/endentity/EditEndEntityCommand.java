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
 * Replaces the data of an existing end entity, through POST /v1/endentity/edit.
 * <p>
 * EJBCA does not merge the request with the stored end entity: it builds a new one from the request and saves it in
 * its place. Without a status it also sets the end entity back to NEW, which lets it enroll again, so
 * {@value #STATUS_ARG} is mandatory here although EJBCA would accept a request without it.
 */
public class EditEndEntityCommand extends EndEntityDataCommandBase {

	private static final Logger log = Logger.getLogger(EditEndEntityCommand.class);

	{
		registerEndEntityDataParameters();
		registerStatusParameter("Status of the end entity after the edit. Mandatory, since EJBCA would otherwise set "
				+ "it to NEW. To keep the current status, give it here.");
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final JsonObject request = buildEndEntityData(parameters);
		if (request == null) {
			return CommandResult.CLI_FAILURE;
		}
		final String status = readChoice(parameters, STATUS_ARG, STATUSES);
		if (status == null) {
			return CommandResult.CLI_FAILURE;
		}
		request.addProperty("status", status);
		final RestResponse response;
		try {
			response = post(V1_PATH + "/edit", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!isDone(response)) {
			return reportNotDone(response);
		}
		log.info("End entity " + parameters.get(USERNAME_ARG) + " updated. Status: " + status);
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "edit";
	}

	@Override
	public String getCommandDescription() {
		return "Replace the data of an existing end entity.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " EJBCA does not merge the change with the stored end entity: it replaces it "
				+ "with what is sent. Every option that is left out is cleared or reset, including the subject alternative "
				+ "name, e-mail, key recovery, notifications, validity times and extension and custom data. Pass every "
				+ "field the end entity should keep, and its status with " + STATUS_ARG + ". The stored password is kept if "
				+ PASSWORD_ARG + " is left out. If editing end entities with "
				+ "this profile needs approval, prints the approval request ID; EJBCA makes the change once it is "
				+ "approved. Requires EJBCA Enterprise.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
