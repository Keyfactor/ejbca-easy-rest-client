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

import java.io.Serial;

/**
 * Thrown when a request to the EJBCA REST API could not be made or no response was received, for example because the
 * TLS handshake or the connection failed. An HTTP error status is not an exception; see {@link RestResponse}.
 */
public class RestCallException extends Exception {

	@Serial
    private static final long serialVersionUID = 1L;

	public RestCallException(final String message, final Throwable cause) {
		super(message, cause);
	}
}
