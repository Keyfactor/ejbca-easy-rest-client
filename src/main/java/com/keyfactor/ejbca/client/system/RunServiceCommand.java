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
package com.keyfactor.ejbca.client.system;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Runs an EJBCA service once, outside its schedule, through /v1/system/service/{service_name}/run.
 */
public class RunServiceCommand extends SystemCommandBase {

	private static final Logger log = Logger.getLogger(RunServiceCommand.class);

	private static final String NAME_ARG = "--name";

	{
		registerParameter(new Parameter(NAME_ARG, "service name", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Name of the service, as shown under Services in the CA UI."));
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String name = parameters.get(NAME_ARG);
		if (StringUtils.isBlank(name)) {
			log.error(NAME_ARG + " can not be empty.");
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = put("/v1/system/service/" + encodePathSegment(name) + "/run", null);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		log.info("Service '" + name + "' has run.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { super.getMainCommand(), "service" };
	}

	@Override
	public String getMainCommand() {
		return "run";
	}

	@Override
	public String getCommandDescription() {
		return "Run an EJBCA service once, outside its schedule.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " For example, run a CRL updater or certificate expiration check now. The "
				+ "command fails if the service does not exist, if it fails, or if it does nothing because there is "
				+ "nothing to do or it is already running; EJBCA's message says which.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
