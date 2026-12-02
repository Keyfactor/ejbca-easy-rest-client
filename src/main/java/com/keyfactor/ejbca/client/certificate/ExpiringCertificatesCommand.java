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

import java.security.cert.Certificate;
import java.security.cert.CertificateParsingException;
import java.util.Base64;
import java.util.Objects;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;
import com.keyfactor.util.CertTools;

/**
 * Lists certificates that expire within a number of days, through /v1/certificate/expire.
 */
public class ExpiringCertificatesCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(ExpiringCertificatesCommand.class);

	private static final String DAYS_ARG = "--days";
	private static final String OFFSET_ARG = "--offset";
	private static final String MAX_RESULTS_ARG = "--maxresults";

	static final int DEFAULT_MAX_RESULTS = 100;

	{
		registerMandatoryArgument(DAYS_ARG, "days", "List certificates that expire within this number of days.");
		registerOptionalArgument(OFFSET_ARG, "offset",
				"Number of certificates to skip, for the next page of results. Default: 0");
		registerOptionalArgument(MAX_RESULTS_ARG, "number",
				"Maximum number of certificates to list. Default: " + DEFAULT_MAX_RESULTS);
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final Integer days = readInteger(parameters, DAYS_ARG, 0, 1);
		final Integer offset = readInteger(parameters, OFFSET_ARG, 0, 0);
		final Integer maxResults = readInteger(parameters, MAX_RESULTS_ARG, DEFAULT_MAX_RESULTS, 1);
		if (days == null || offset == null || maxResults == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = get(V1_PATH + "/expire?days=" + days + "&offset=" + offset + "&maxNumberOfResults=" + maxResults);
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
			final JsonObject json = response.getBodyAsJsonObject();
			final JsonObject certificates = json.getAsJsonObject("certificates_rest_response");
			int count = 0;
			if (certificates != null && certificates.has("certificates")) {
				for (final JsonElement element : certificates.getAsJsonArray("certificates")) {
					log.info(describe(element.getAsJsonObject()));
					count++;
				}
			}
			log.info(count + " certificate(s) expire within " + days + " day(s)"
					+ (offset > 0 ? ", starting at offset " + offset : "") + ".");
			final JsonObject pagination = json.getAsJsonObject("pagination_rest_response_component");
			if (pagination != null && Boolean.TRUE.equals(JsonUtil.getBoolean(pagination, "more_results"))) {
				log.info(JsonUtil.getLong(pagination, "number_of_results") + " more. Run again with " + OFFSET_ARG + " "
						+ JsonUtil.getLong(pagination, "next_offset") + " to list them.");
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException
				| IllegalArgumentException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/**
	 * Describes one certificate on one line: serial number, subject DN, expiry date and profiles. EJBCA also returns
	 * certificates that are not X.509, such as SSH certificates, and for those only the serial number and profiles are
	 * shown.
	 */
	private static String describe(final JsonObject json) {
		// EJBCA 9.10 leaves the profiles out of this response, so they are only shown when they are there
		final String certificateProfile = JsonUtil.getString(json, "certificate_profile");
		final String endEntityProfile = JsonUtil.getString(json, "end_entity_profile");
		final String profiles = certificateProfile == null && endEntityProfile == null ? ""
				: "  certificate profile: " + Objects.toString(certificateProfile, "-") + ", end entity profile: "
						+ Objects.toString(endEntityProfile, "-");
		final String serialNumber = JsonUtil.getString(json, "serial_number");
		final String encoded = JsonUtil.getString(json, "certificate");
		if (encoded == null) {
			return serialNumber + "  (EJBCA sent no certificate)" + profiles;
		}
		final Certificate certificate;
		try {
			certificate = CertTools.getCertfromByteArray(Base64.getDecoder().decode(encoded), Certificate.class);
		} catch (CertificateParsingException e) {
			return serialNumber + "  (not an X.509 certificate, use --json to see it)" + profiles;
		}
		return serialNumber + "  " + CertTools.getSubjectDN(certificate) + "  expires "
				+ CertTools.getNotAfter(certificate).toInstant() + profiles;
	}

	@Override
	public String getMainCommand() {
		return "expiring";
	}

	@Override
	public String getCommandDescription() {
		return "List the certificates that expire within a number of days.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Prints the serial number, subject DN and expiry date of each "
				+ "certificate. If there are more than " + MAX_RESULTS_ARG + ", the output says which " + OFFSET_ARG
				+ " lists the next ones.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
