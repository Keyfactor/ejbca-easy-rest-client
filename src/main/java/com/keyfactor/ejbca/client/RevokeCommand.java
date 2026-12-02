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

import java.io.FileNotFoundException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.List;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;
import com.google.gson.JsonObject;

import com.keyfactor.util.CertTools;

/**
 * A CLI command for revoking a certificate through the EJBCA REST API.
 *
 */
public class RevokeCommand extends ErceRestCommandBase {

	private static final String REVOCATION_DEFAULT = "UNSPECIFIED";

	private static final String COMMAND_URL_PREFIX = "/v1/certificate/";
	// Structure of URL is going to be prefix/<ISSUER DN>/<SN_IN_HEX>/suffix
	// e.g.
	// /v1/certificate/{issuer_dn}/{certificate_serial_number}/revoke
	private static final String COMMAND_URL_SUFFIX = "/revoke";

	private static final String ISSUER_ARG = "--issuer";
	private static final String SN_ARG = "--serialnumber";
	private static final String CERTIFICATE_ARG = "--certificate";
	private static final String REASON_ARG = "--reason";
	private static final String DATE_ARG = "--date";

	private static final Logger log = Logger.getLogger(RevokeCommand.class);

	{
		registerParameter(new Parameter(ISSUER_ARG, "Issuer DN", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "DN of the issuing CA. Must be defined along with " + SN_ARG
						+ "OR a certificate file must be specified with " + CERTIFICATE_ARG));
		registerParameter(new Parameter(SN_ARG, "Serial number in hex", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"The serial number of the certificate in hex format. Must be defined along with " + ISSUER_ARG
						+ "OR a certificate file must be specified with " + CERTIFICATE_ARG));
		registerParameter(new Parameter(CERTIFICATE_ARG, "filename", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "The location of the PEM encoded certificate to revoke. Either this or "
						+ SN_ARG + " AND " + ISSUER_ARG + " need to be defined"));
		registerParameter(new Parameter(REASON_ARG, "Revocation reason. ", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT,
				"Revocation Reason. Must be one of the following: [NOT_REVOKED, UNSPECIFIED ,KEY_COMPROMISE, CA_COMPROMISE, AFFILIATION_CHANGED, "
						+ "SUPERSEDED, CESSATION_OF_OPERATION, CERTIFICATE_HOLD, REMOVE_FROM_CRL, PRIVILEGES_WITHDRAWN, AA_COMPROMISE]. Default: UNSPECIFIED"));
		registerParameter(
				new Parameter(DATE_ARG, "date", MandatoryMode.OPTIONAL, StandaloneMode.FORBID, ParameterMode.ARGUMENT,
						"Revocation date as a ISO 8601 Date string, eg. '2018-06-15T14:07:09Z'. Default: now"));

	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		// We need to have either a issuer+serial number or a certificate file defined.
		String issuerDn = parameters.get(ISSUER_ARG);
		String serialnumber = parameters.get(SN_ARG);
		final String certificateFile = parameters.get(CERTIFICATE_ARG);
		if ((!StringUtils.isBlank(serialnumber) && !StringUtils.isBlank(issuerDn)) == !StringUtils.isBlank(certificateFile)) {
			log.error("Cannot define both (" + SN_ARG + " + " + ISSUER_ARG + ") and " + CERTIFICATE_ARG);
			return CommandResult.CLI_FAILURE;
		} else if (StringUtils.isBlank(serialnumber) && StringUtils.isBlank(issuerDn)
				&& StringUtils.isBlank(certificateFile)) {
			log.error("One combination of of " + SN_ARG + " and " + CERTIFICATE_ARG + " must be defined.");
			return CommandResult.CLI_FAILURE;
		} else if (!StringUtils.isBlank(certificateFile)) {
			// Let's read the SN from the given file.
			final List<X509Certificate> certificates;
			try {
				certificates = CertTools.getCertsFromPEM(certificateFile, X509Certificate.class);
			} catch (CertificateParsingException e) {
				log.error("Certificate file " + certificateFile + " does not appear to be a correct certificate.");
				return CommandResult.CLI_FAILURE;
			} catch (FileNotFoundException e) {
				log.error("Certificate file " + certificateFile + " was not found or could not be read.");
				return CommandResult.CLI_FAILURE;
			}
			// If it's a chain, we just need to use the first cert in the chain.
			serialnumber = CertTools.getSerialNumberAsString(certificates.get(0));
			issuerDn = CertTools.getIssuerDN(certificates.get(0));
		}

		String revocationReason = parameters.get(REASON_ARG);
		if (StringUtils.isBlank(revocationReason)) {
			revocationReason = REVOCATION_DEFAULT;
		}
		final String path = buildPath(issuerDn, serialnumber, revocationReason, parameters.get(DATE_ARG));
		final RestResponse response;
		try {
			response = put(path, new JsonObject());
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		log.info("Certificate with serial number " + serialnumber + " from issuer " + issuerDn
				+ " was succesfully revoked.");
		return CommandResult.SUCCESS;
	}

	/**
	 * Builds the request path. The date is only sent when one was given: a date set by the client is never exactly
	 * EJBCA's "now", so EJBCA treats it as back-dated, which most certificate profiles do not allow. Without a date,
	 * EJBCA revokes at its own current time.
	 *
	 * @param revocationDate the date given with {@value #DATE_ARG}, or null
	 */
	static String buildPath(final String issuerDn, final String serialNumber, final String revocationReason,
			final String revocationDate) {
		// encodePathSegment is also used for the query values: it encodes '+' as %2B, where a literal '+' would be
		// read as a space and a lowercase %2b is rejected by Undertow
		final StringBuilder path = new StringBuilder(COMMAND_URL_PREFIX).append(encodePathSegment(issuerDn))
				.append('/').append(encodePathSegment(serialNumber)).append(COMMAND_URL_SUFFIX).append("?reason=")
				.append(encodePathSegment(revocationReason));
		if (!StringUtils.isBlank(revocationDate)) {
			path.append("&date=").append(encodePathSegment(revocationDate));
		}
		return path.toString();
	}

	@Override
	public String getMainCommand() {
		return "revoke";
	}

	@Override
	public String getCommandDescription() {
		return "Command for revoking a certificate, either by specifying a certificate or a CA Name and certificate serial number.";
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
