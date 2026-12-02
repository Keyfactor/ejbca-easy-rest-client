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

import java.io.StringWriter;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.WriterAppender;
import org.apache.logging.log4j.core.layout.PatternLayout;

/**
 * Collects what a class logs while it is open, so a test can check a command's output. Erce prints its output
 * through log4j, so this is what the user sees on the console.
 */
public final class LogCapture implements AutoCloseable {

	private final StringWriter output = new StringWriter();
	private final Logger logger;
	private final WriterAppender appender;

	/** Starts collecting what the logger of <code>loggerClass</code> logs. */
	public LogCapture(final Class<?> loggerClass) {
		logger = (Logger) LogManager.getLogger(loggerClass);
		appender = WriterAppender.newBuilder()
				.setName("LogCapture-" + loggerClass.getSimpleName())
				.setLayout(PatternLayout.newBuilder().setPattern("%m%n").build())
				.setTarget(output)
				.build();
		appender.start();
		logger.addAppender(appender);
	}

	/** @return everything logged so far, one message per line */
	public String getOutput() {
		return output.toString();
	}

	@Override
	public void close() {
		logger.removeAppender(appender);
		appender.stop();
	}
}
