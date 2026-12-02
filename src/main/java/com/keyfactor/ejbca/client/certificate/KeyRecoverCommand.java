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
package com.keyfactor.ejbca.client.certificate;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Marks a certificate for key recovery, through /v2/certificate/{issuer_dn}/{certificate_serial_number}/keyrecover.
 */
public class KeyRecoverCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(KeyRecoverCommand.class);

	{
		registerCertificateIdParameters();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final CertificateId certificate = readCertificateId(parameters);
		if (certificate == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = put(toCertificatePath(V2_PATH, certificate, "keyrecover"), null);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		if (isWaitingForApproval(response)) {
			return reportWaitingForApproval(response);
		}
		log.info("Certificate with serial number " + certificate.serialNumber() + " from issuer "
				+ certificate.issuerDn() + " was marked for key recovery.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "keyrecover";
	}

	@Override
	public String getCommandDescription() {
		return "Mark a certificate for key recovery.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Key recovery must be enabled in EJBCA, and the certificate's keys must "
				+ "have been stored for recovery. Choose the certificate with " + ISSUER_ARG + " and " + SERIAL_NUMBER_ARG
				+ ", or with " + CERTIFICATE_ARG + ".";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
