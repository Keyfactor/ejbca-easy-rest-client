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
package com.keyfactor.ejbca.client.ca.management;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Deactivates a CA through the /v1/ca_management/{ca_name}/deactivate endpoint.
 */
public class DeactivateCaCommand extends CaCommandBase {

	private static final String COMMAND_PATH_PREFIX = "/v1/ca_management/";
	private static final String COMMAND_PATH_SUFFIX = "/deactivate";

	private static final Logger log = Logger.getLogger(DeactivateCaCommand.class);

	private static final String CA_NAME = "--name";

	{
		registerMandatoryArgument(CA_NAME, "Name", "Name of the CA to deactivate.");
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final String caName = parameters.get(CA_NAME);
		final RestResponse response;
		try {
			response = put(COMMAND_PATH_PREFIX + encodePathSegment(caName) + COMMAND_PATH_SUFFIX, null);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (isWaitingForApproval(response)) {
			return reportWaitingForApproval(response, requestId -> "The CA is deactivated when the request has been "
					+ "approved; nothing more needs to be run.");
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		log.info("CA with name '" + caName + "' was deactivated.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "deactivate";
	}

	@Override
	public String getCommandDescription() {
		return "Deactivate a CA";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription();
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

}
