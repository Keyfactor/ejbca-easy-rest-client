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

import java.io.IOException;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;

import org.apache.commons.io.IOUtils;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;

public class CreateCrlCommand extends CaCommandBase {

	private static final String COMMAND_URL_PREFIX = "/ejbca/ejbca-rest-api/v1/ca/";
	private static final String COMMAND_URL_POSTFIX = "/createcrl";

	private static final Logger log = Logger.getLogger(CreateCrlCommand.class);

	private static final String ISSUER_DN_ARG = "--issuerdn";
	private static final String DELTA_ARG = "--delta";

	{
		registerParameter(new Parameter(ISSUER_DN_ARG, "Issuer Dn", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "The Subject DN of the sought CA."));
		registerParameter(new Parameter(DELTA_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.FLAG, "Set this flag to create a Delta CRL"));
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final String subjectDn = parameters.get(ISSUER_DN_ARG);
		String restUrl = "https://" + getHostname() +
                COMMAND_URL_PREFIX + URLEncoder.encode(subjectDn, StandardCharsets.UTF_8) + COMMAND_URL_POSTFIX;
		final boolean delta = parameters.containsKey(DELTA_ARG);
		restUrl += "?deltacrl=" + delta;

		try {

			final HttpPost request = new HttpPost(restUrl);
			try (CloseableHttpResponse response = performRESTAPIRequest(getSslContext(), request)) {
				final InputStream entityContent = response.getEntity().getContent();
				String responseString = IOUtils.toString(entityContent, StandardCharsets.UTF_8);
				switch (response.getStatusLine().getStatusCode()) {
				case 404:
					log.error("Return code was: 404: " + responseString);
					break;
				case 200:
				case 201:
					final JsonObject actualJsonObject = JsonUtil.parseObject(responseString);
					final Boolean success = JsonUtil.getBoolean(actualJsonObject, "all_success");
					if (success) {
						final String issuerDn = JsonUtil.getString(actualJsonObject, "issuer_dn");
						final Long latestCrlVersion = JsonUtil.getLong(actualJsonObject, "latest_crl_version");
						final Long latestDeltaCrlVersion = JsonUtil.getLong(actualJsonObject, "latest_delta_crl_version");
						log.info("Updated CRL for CA with Subject DN '" + issuerDn + "'");
						log.info("Latest CRL Version: " + latestCrlVersion);
						if (latestDeltaCrlVersion > 0) {
							log.info("Latest Delta CRL version: " + latestDeltaCrlVersion);
						}
					} else {
						log.warn("CRL could not be generated. See logs for more information.");
						return CommandResult.FUNCTIONAL_FAILURE;
					}
					break;
				default:
					log.error("Return code was: " + response.getStatusLine().getStatusCode() + ": " + responseString);
					break;
				}
			} catch (KeyManagementException | UnrecoverableKeyException | NoSuchAlgorithmException | KeyStoreException
					| JsonParseException e) {
				log.error("Could not perform request: " + e.getMessage());
				return CommandResult.FUNCTIONAL_FAILURE;
			}

		} catch (IOException e) {
			throw new IllegalStateException("Unknown IOException was caught.", e);
		}

		return CommandResult.SUCCESS;
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription();
	}

	@Override
	public String getCommandDescription() {
		return "Create a CRL for a given CA.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

	@Override
	public String getMainCommand() {
		return "createcrl";
	}

}
