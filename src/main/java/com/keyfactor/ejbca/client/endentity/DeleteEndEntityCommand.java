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

import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Deletes an end entity, through DELETE /v1/endentity/{endentity_name}. Its certificates are kept.
 */
public class DeleteEndEntityCommand extends EndEntityCommandBase {

	private static final Logger log = Logger.getLogger(DeleteEndEntityCommand.class);

	{
		registerUsernameParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String username = readUsername(parameters);
		if (username == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = delete(toEndEntityPath(username, null));
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!isDone(response)) {
			return reportNotDone(response);
		}
		// EJBCA gives the same answer for an end entity that does not exist (found in QA against EJBCA 9.10)
		log.info("EJBCA accepted the delete of end entity " + username + ". It gives the same answer when the end entity "
				+ "does not exist.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "delete";
	}

	@Override
	public String getCommandDescription() {
		return "Delete an end entity. Its certificates are kept, and are not revoked.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Acts at once, without asking for confirmation. To revoke the certificates "
				+ "as well, use 'endentity revoke --delete'. EJBCA also reports success for an end entity that does not "
				+ "exist, so a successful run does not prove that it existed. Requires EJBCA Enterprise.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
