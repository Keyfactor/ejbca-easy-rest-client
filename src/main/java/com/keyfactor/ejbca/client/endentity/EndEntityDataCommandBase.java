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

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.regex.Pattern;

import org.apache.commons.lang3.StringUtils;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

/**
 * Base class for <code>endentity add</code> and <code>endentity edit</code>, which send the same end entity data
 * (EJBCA's <code>AddEndEntityRestRequest</code>).
 */
public abstract class EndEntityDataCommandBase extends EndEntityCommandBase {

	private static final String SUBJECT_DN_ARG = "--subjectdn";
	private static final String SUBJECT_ALT_NAME_ARG = "--subjectaltname";
	private static final String EMAIL_ARG = "--email";
	private static final String CA_ARG = "--ca";
	private static final String CERTIFICATE_PROFILE_ARG = "--certificateprofile";
	private static final String END_ENTITY_PROFILE_ARG = "--endentityprofile";
	private static final String KEY_RECOVERABLE_ARG = "--keyrecoverable";
	private static final String SEND_NOTIFICATION_ARG = "--sendnotification";
	private static final String START_TIME_ARG = "--starttime";
	private static final String END_TIME_ARG = "--endtime";
	private static final String CERTIFICATE_SERIAL_NUMBER_ARG = "--certificateserialnumber";
	private static final String CARD_NUMBER_ARG = "--cardnumber";
	private static final String ACCOUNT_BINDING_ID_ARG = "--accountbindingid";
	private static final String EXTENSION_DATA_FILE_ARG = "--extensiondatafile";
	private static final String CUSTOM_DATA_FILE_ARG = "--customdatafile";

	/** A data file is a short list. A larger file is most likely the wrong file, and is not read. */
	static final long MAX_DATA_FILE_SIZE = 1024 * 1024;

	/**
	 * The format EJBCA requires for the start and end time. EJBCA's description calls it ISO 8601, but its validator
	 * only takes a space between the date and the time, and no time zone.
	 */
	private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss")
			.withResolverStyle(ResolverStyle.STRICT);

	private static final Pattern HEX = Pattern.compile("[0-9A-Fa-f]+");

	/** The options that take a string and are sent as is when given, and the JSON member each one is sent as. */
	private static final String[][] STRING_OPTIONS = { { USERNAME_ARG, "username" }, { SUBJECT_DN_ARG, "subject_dn" },
			{ SUBJECT_ALT_NAME_ARG, "subject_alt_name" }, { EMAIL_ARG, "email" }, { CA_ARG, "ca_name" },
			{ CERTIFICATE_PROFILE_ARG, "certificate_profile_name" }, { END_ENTITY_PROFILE_ARG, "end_entity_profile_name" },
			{ CARD_NUMBER_ARG, "card_number" }, { ACCOUNT_BINDING_ID_ARG, "account_binding_id" } };

	/**
	 * Registers the end entity data options. Call this from the initializer of a subclass.
	 */
	protected void registerEndEntityDataParameters() {
		registerUsernameParameter();
		registerEndEntityPasswordParameter("Enrollment password of the end entity. Optional: the end entity profile may "
				+ "generate one or not require one.");
		registerMandatoryArgument(SUBJECT_DN_ARG, "Subject DN", "Subject DN, for example \"CN=John Doe,O=Example,C=SE\".");
		registerOptionalArgument(SUBJECT_ALT_NAME_ARG, "Subject Alt Name",
				"Subject alternative name, for example \"dNSName=www.example.com,rfc822Name=john.doe@example.com\".");
		registerOptionalArgument(EMAIL_ARG, "e-mail", "E-mail address of the end entity.");
		registerMandatoryArgument(CA_ARG, "CA Name", "Name of the CA that issues the end entity's certificates.");
		registerMandatoryArgument(CERTIFICATE_PROFILE_ARG, "Certificate Profile Name", "Certificate profile name.");
		registerMandatoryArgument(END_ENTITY_PROFILE_ARG, "End Entity Profile Name", "End entity profile name.");
		registerTokenParameter("Token type: USERGENERATED for a certificate request made by the client, or the keystore "
				+ "type for a keystore generated by EJBCA.");
		registerFlag(KEY_RECOVERABLE_ARG, "Set this flag to make the end entity's keys recoverable. The end entity "
				+ "profile must allow key recovery.");
		registerFlag(SEND_NOTIFICATION_ARG, "Set this flag to send the notifications set up in the end entity profile.");
		registerOptionalArgument(START_TIME_ARG, "time",
				"Start of the certificate validity, as yyyy-MM-dd HH:mm:ss (with a space, not a T), for example "
						+ "\"2026-06-15 14:07:09\". The certificate profile must allow validity override.");
		registerOptionalArgument(END_TIME_ARG, "time",
				"End of the certificate validity, as yyyy-MM-dd HH:mm:ss, like " + START_TIME_ARG + ".");
		registerOptionalArgument(CERTIFICATE_SERIAL_NUMBER_ARG, "Serial number in hex",
				"Serial number for the next certificate, in hex without a prefix. The certificate profile must allow "
						+ "serial number override.");
		registerOptionalArgument(CARD_NUMBER_ARG, "card number", "Card number of the end entity.");
		registerOptionalArgument(ACCOUNT_BINDING_ID_ARG, "ID", "External account binding ID.");
		registerOptionalArgument(EXTENSION_DATA_FILE_ARG, "filename",
				"JSON file with certificate extension data, as a list: [{\"name\": \"<OID>\", \"value\": \"<value>\"}]. "
						+ "The certificate profile must allow the extensions.");
		registerOptionalArgument(CUSTOM_DATA_FILE_ARG, "filename",
				"JSON file with custom end entity data, as a list: [{\"name\": \"<name>\", \"value\": \"<value>\"}].");
	}

	/**
	 * Builds the request body from the end entity data options. Only the options that were given are sent.
	 *
	 * @return the request, or null if an option is invalid (the error has been logged)
	 */
	protected JsonObject buildEndEntityData(final ParameterContainer parameters) {
		if (readUsername(parameters) == null) {
			return null;
		}
		final JsonObject request = new JsonObject();
		for (final String[] option : STRING_OPTIONS) {
			final String value = parameters.get(option[0]);
			if (!StringUtils.isBlank(value)) {
				request.addProperty(option[1], value);
			}
		}
		final String password = parameters.get(PASSWORD_ARG);
		if (password != null) {
			request.addProperty("password", password);
		}
		final String token = readChoice(parameters, TOKEN_ARG, TOKEN_TYPES);
		if (token == null) {
			return null;
		}
		request.addProperty("token", token);
		if (parameters.containsKey(KEY_RECOVERABLE_ARG)) {
			request.addProperty("key_recoverable", true);
		}
		if (parameters.containsKey(SEND_NOTIFICATION_ARG)) {
			request.addProperty("send_notification", true);
		}
		if (!addTime(request, "start_time", parameters, START_TIME_ARG)
				|| !addTime(request, "end_time", parameters, END_TIME_ARG)) {
			return null;
		}
		final String serialNumber = parameters.get(CERTIFICATE_SERIAL_NUMBER_ARG);
		if (!StringUtils.isBlank(serialNumber)) {
			final BigInteger parsed = parseHexSerialNumber(serialNumber.trim());
			if (parsed == null) {
				return null;
			}
			// EJBCA reads it as a BigInteger, so it is sent as a JSON number
			request.addProperty("certificate_serial_number", parsed);
		}
		if (!addDataFile(request, "extension_data", parameters, EXTENSION_DATA_FILE_ARG)
				|| !addDataFile(request, "custom_data", parameters, CUSTOM_DATA_FILE_ARG)) {
			return null;
		}
		return request;
	}

	/**
	 * Adds a start or end time, after checking that it is in the format EJBCA requires.
	 *
	 * @return false if the time is not in that format (the error has been logged)
	 */
	private boolean addTime(final JsonObject request, final String memberName, final ParameterContainer parameters,
			final String argument) {
		final String value = parameters.get(argument);
		if (StringUtils.isBlank(value)) {
			return true;
		}
		try {
			LocalDateTime.parse(value.trim(), TIME_FORMAT);
		} catch (DateTimeParseException e) {
			getLogger().error(argument + " must be a date and time as yyyy-MM-dd HH:mm:ss, for example "
					+ "\"2026-06-15 14:07:09\", but was '" + value + "'.");
			return false;
		}
		request.addProperty(memberName, value.trim());
		return true;
	}

	/**
	 * @return the serial number, or null if it is not a positive hex number (the error has been logged)
	 */
	private BigInteger parseHexSerialNumber(final String value) {
		// Checked with a pattern because BigInteger also takes a leading sign
		if (HEX.matcher(value).matches()) {
			final BigInteger serialNumber = new BigInteger(value, 16);
			if (serialNumber.signum() > 0) {
				return serialNumber;
			}
		}
		getLogger().error(CERTIFICATE_SERIAL_NUMBER_ARG + " must be a positive hex number without a prefix, but was '"
				+ value + "'.");
		return null;
	}


	/**
	 * Reads a data file and adds its list to the request.
	 *
	 * @return false if the file can not be read or is not a JSON array of name and value pairs (the error has been
	 *         logged)
	 */
	private boolean addDataFile(final JsonObject request, final String memberName, final ParameterContainer parameters,
			final String argument) {
		final String fileName = parameters.get(argument);
		if (StringUtils.isBlank(fileName)) {
			return true;
		}
		final JsonArray data = readDataFile(fileName);
		if (data == null) {
			return false;
		}
		request.add(memberName, data);
		return true;
	}

	/**
	 * Reads a data file, which must hold a JSON array of objects with a string <code>name</code> and
	 * <code>value</code>.
	 *
	 * @return the array, or null if the file can not be read or is not in that form (the error has been logged)
	 */
	private JsonArray readDataFile(final String fileName) {
		final JsonElement content;
		try {
			final Path path = Path.of(fileName);
			if (Files.size(path) > MAX_DATA_FILE_SIZE) {
				getLogger().error("File " + fileName + " is larger than " + MAX_DATA_FILE_SIZE / 1024
						+ " KiB, which is too large for a data file.");
				return null;
			}
			content = JsonParser.parseString(Files.readString(path, StandardCharsets.UTF_8));
		} catch (NoSuchFileException e) {
			getLogger().error("File " + fileName + " was not found.");
			return null;
		} catch (IOException e) {
			getLogger().error("File " + fileName + " can not be read: " + e.getMessage());
			return null;
		} catch (JsonParseException e) {
			getLogger().error("File " + fileName + " is not valid JSON: " + e.getMessage());
			return null;
		}
		final String expected = "File " + fileName + " must hold a JSON array such as [{\"name\": \"...\", \"value\": "
				+ "\"...\"}]";
		if (!content.isJsonArray()) {
			getLogger().error(expected + ".");
			return null;
		}
		for (final JsonElement element : content.getAsJsonArray()) {
			if (!element.isJsonObject() || !isString(element.getAsJsonObject(), "name")
					|| StringUtils.isBlank(element.getAsJsonObject().get("name").getAsString())
					|| !isString(element.getAsJsonObject(), "value")) {
				getLogger().error(expected + ", but it contains '" + element + "'.");
				return null;
			}
		}
		return content.getAsJsonArray();
	}

	private static boolean isString(final JsonObject json, final String memberName) {
		final JsonElement element = json.get(memberName);
		return element != null && element.isJsonPrimitive() && element.getAsJsonPrimitive().isString();
	}
}
