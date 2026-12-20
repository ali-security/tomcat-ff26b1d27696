/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http11;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.Request;
import org.apache.tomcat.util.http.parser.HttpParser;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;
import org.easymock.EasyMock;
import org.easymock.IAnswer;

/**
 * Tests that an I/O error during {@link Http11InputBuffer} reads leaves the
 * input buffer in a consistent state so that data left over in the buffer from
 * previous requests on the same connection is never exposed (CVE-2024-21733).
 */
public class TestHttp11InputBufferReadError {

    private static final String SECRET = "TOP-SECRET-TOKEN-0123456789";

    // A long first request so that its bytes (including the secret) remain in
    // the backing array beyond the end of the shorter second request.
    private static final String REQUEST_1 =
            "GET /first HTTP/1.1\r\n" +
            "Host: localhost\r\n" +
            "X-Padding: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n" +
            "X-Secret: " + SECRET + "\r\n" +
            "\r\n";

    private static final String REQUEST_2_HEADERS =
            "POST / HTTP/1.1\r\n" +
            "Host: localhost\r\n" +
            "Content-Length: 100\r\n" +
            "\r\n";

    private static final String REQUEST_2_PARTIAL_BODY = "This is 16 bytes";


    /*
     * Client sends a request containing sensitive data, then sends a second
     * request on the same connection with a partial body and closes the
     * connection. The read that observes the closed connection fails. Any
     * subsequent read / available() must not report the stale bytes left in
     * the buffer by the first request.
     */
    @Test
    public void testReadErrorDoesNotExposeStaleData() throws Exception {
        Deque<Object> reads = new ArrayDeque<>();
        reads.add(REQUEST_1);
        reads.add(REQUEST_2_HEADERS + REQUEST_2_PARTIAL_BODY);
        reads.add(new IOException("Connection reset by peer"));

        Http11InputBuffer inputBuffer = createInputBuffer(reads, false);

        parseFirstRequestAndMoveToSecond(inputBuffer);

        // Read the partial body of the second request
        TesterBufferHandler handler = new TesterBufferHandler();
        int read = inputBuffer.doRead(handler);
        Assert.assertEquals(REQUEST_2_PARTIAL_BODY.length(), read);
        Assert.assertEquals(REQUEST_2_PARTIAL_BODY, handler.consumeString());

        // Client closes the connection. The next read fails.
        try {
            inputBuffer.doRead(handler);
            Assert.fail("Expected an IOException when the socket read fails");
        } catch (IOException expected) {
            // Expected
        }

        // No data may be reported as available after the failed read
        Assert.assertEquals(0, inputBuffer.available(false));

        // A further read attempt (e.g. by an application that ignores the
        // first IOException) must fail again rather than returning stale data
        String leaked = null;
        try {
            int len = inputBuffer.doRead(handler);
            if (len > 0) {
                leaked = handler.consumeString();
            }
        } catch (IOException expected) {
            // Expected
        }
        Assert.assertNull("Stale request data was exposed: [" + leaked + "]", leaked);

        // Nothing must be offered as leftover data either (e.g. for upgrade)
        Assert.assertNull(inputBuffer.getLeftover());
    }


    /*
     * Some I/O errors (e.g. NIO2) can result in the buffer position being reset
     * to zero during the failed read. This invalidates the mark and must not
     * result in stale data being exposed nor in the original IOException being
     * replaced by an unexpected runtime exception.
     */
    @Test
    public void testReadErrorWithPositionResetDoesNotExposeStaleData() throws Exception {
        Deque<Object> reads = new ArrayDeque<>();
        reads.add(REQUEST_1);
        reads.add(REQUEST_2_HEADERS + REQUEST_2_PARTIAL_BODY);
        reads.add(new IOException("Connection reset by peer"));

        Http11InputBuffer inputBuffer = createInputBuffer(reads, true);

        parseFirstRequestAndMoveToSecond(inputBuffer);

        TesterBufferHandler handler = new TesterBufferHandler();
        int read = inputBuffer.doRead(handler);
        Assert.assertEquals(REQUEST_2_PARTIAL_BODY.length(), read);
        Assert.assertEquals(REQUEST_2_PARTIAL_BODY, handler.consumeString());

        try {
            inputBuffer.doRead(handler);
            Assert.fail("Expected an IOException when the socket read fails");
        } catch (IOException expected) {
            // Expected
        }

        Assert.assertEquals(0, inputBuffer.available(false));

        String leaked = null;
        try {
            int len = inputBuffer.doRead(handler);
            if (len > 0) {
                leaked = handler.consumeString();
            }
        } catch (IOException expected) {
            // Expected
        }
        Assert.assertNull("Stale request data was exposed: [" + leaked + "]", leaked);
        Assert.assertNull(inputBuffer.getLeftover());
    }


    /*
     * Negative control: a successful read after a successful read continues to
     * return the expected data.
     */
    @Test
    public void testReadWithoutErrorReturnsData() throws Exception {
        Deque<Object> reads = new ArrayDeque<>();
        reads.add(REQUEST_1);
        reads.add(REQUEST_2_HEADERS + REQUEST_2_PARTIAL_BODY);
        reads.add("More body");

        Http11InputBuffer inputBuffer = createInputBuffer(reads, false);

        parseFirstRequestAndMoveToSecond(inputBuffer);

        TesterBufferHandler handler = new TesterBufferHandler();
        Assert.assertEquals(REQUEST_2_PARTIAL_BODY.length(), inputBuffer.doRead(handler));
        Assert.assertEquals(REQUEST_2_PARTIAL_BODY, handler.consumeString());

        Assert.assertEquals(9, inputBuffer.doRead(handler));
        Assert.assertEquals("More body", handler.consumeString());
    }


    private static void parseFirstRequestAndMoveToSecond(Http11InputBuffer inputBuffer)
            throws IOException {
        // First request
        Assert.assertTrue(inputBuffer.parseRequestLine(false, 0, 0));
        Assert.assertTrue(inputBuffer.parseHeaders());
        inputBuffer.endRequest();
        inputBuffer.nextRequest();

        // Second request (kept alive)
        Assert.assertTrue(inputBuffer.parseRequestLine(true, 0, 0));
        Assert.assertTrue(inputBuffer.parseHeaders());
    }


    private static Http11InputBuffer createInputBuffer(final Deque<Object> reads,
            final boolean resetPositionOnError) throws IOException {

        @SuppressWarnings("unchecked")
        SocketWrapperBase<Object> wrapper = EasyMock.createNiceMock(SocketWrapperBase.class);

        EasyMock.expect(wrapper.getSocketBufferHandler()).andStubReturn(
                new SocketBufferHandler(1024, 1024, false));
        EasyMock.expect(Boolean.valueOf(wrapper.hasDataToRead())).andStubReturn(Boolean.TRUE);
        EasyMock.expect(Integer.valueOf(wrapper.read(EasyMock.anyBoolean(),
                EasyMock.anyObject(ByteBuffer.class)))).andStubAnswer(new IAnswer<Integer>() {
                    @Override
                    public Integer answer() throws Throwable {
                        ByteBuffer to = (ByteBuffer) EasyMock.getCurrentArguments()[1];
                        Object next = reads.poll();
                        if (next == null) {
                            return Integer.valueOf(0);
                        }
                        if (next instanceof IOException) {
                            // Keep failing for any subsequent read
                            reads.addFirst(next);
                            if (resetPositionOnError) {
                                to.position(0);
                            }
                            throw (IOException) next;
                        }
                        byte[] bytes = ((String) next).getBytes(StandardCharsets.ISO_8859_1);
                        to.put(bytes);
                        return Integer.valueOf(bytes.length);
                    }
                });
        EasyMock.replay(wrapper);

        Http11InputBuffer inputBuffer = new Http11InputBuffer(new Request(), 8192, true,
                new HttpParser(null, null));
        inputBuffer.init(wrapper);
        return inputBuffer;
    }


    private static class TesterBufferHandler implements ApplicationBufferHandler {

        private ByteBuffer byteBuffer;

        @Override
        public void setByteBuffer(ByteBuffer buffer) {
            byteBuffer = buffer;
        }

        @Override
        public ByteBuffer getByteBuffer() {
            return byteBuffer;
        }

        @Override
        public void expand(int size) {
            // NO-OP
        }

        String consumeString() {
            String result = new String(byteBuffer.array(), byteBuffer.arrayOffset() + byteBuffer.position(),
                    byteBuffer.remaining(), StandardCharsets.ISO_8859_1);
            byteBuffer.position(byteBuffer.limit());
            return result;
        }
    }
}
