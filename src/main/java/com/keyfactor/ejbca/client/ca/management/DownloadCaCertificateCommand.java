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
 * Allows for the download of a CA certificate chain
 */

public class DownloadCaCertificateCommand extends CaCommandBase {

	private static final String COMMAND_PATH_PREFIX = "/v1/ca/";
	private static final String COMMAND_PATH_SUFFIX = "/certificate/download";

	private static final Logger log = Logger.getLogger(DownloadCaCertificateCommand.class);

	private static final String SUBJECT_DN_ARG = "--subjectdn";

	{
		registerMandatoryArgument(SUBJECT_DN_ARG, "Subject Dn", "The Subject DN of the sought CA.");
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final String subjectDn = parameters.get(SUBJECT_DN_ARG);
		final RestResponse response;
		try {
			response = get(COMMAND_PATH_PREFIX + encodePathSegment(subjectDn) + COMMAND_PATH_SUFFIX);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		log.info("EJBCA returned the following certificate(s):");
		log.info(response.getBody());
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "downloadcert";
	}

	@Override
	public String getCommandDescription() {
		return "Download the certificate chain of a given CA.";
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
