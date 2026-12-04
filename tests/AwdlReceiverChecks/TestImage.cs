using System.Buffers.Binary;

internal static class TestImage
{
    // Fixed RGB pattern and DEFLATE stored blocks give a portable reference digest.
    internal static byte[] Png()
    {
        const int width = 384, height = 300;
        byte[] pixels = new byte[height * (1 + 3 * width)];
        int i = 0;
        for (int y = 0; y < height; y++)
        {
            i++; // PNG filter type 0
            for (int x = 0; x < width; x++)
            {
                pixels[i++] = (byte)(7*x + 3*y);
                pixels[i++] = (byte)(5*y + x);
                pixels[i++] = (byte)(11*(x^y));
            }
        }
        using var zlib = new MemoryStream();
        zlib.Write([0x78, 0x01]);
        Span<byte> blockHeader = stackalloc byte[5];
        for (int offset = 0; offset < pixels.Length;)
        {
            ushort length = (ushort)Math.Min(ushort.MaxValue, pixels.Length - offset);
            blockHeader[0] = (byte)(offset + length == pixels.Length ? 1 : 0);
            BinaryPrimitives.WriteUInt16LittleEndian(blockHeader[1..], length);
            BinaryPrimitives.WriteUInt16LittleEndian(blockHeader[3..], (ushort)~length);
            zlib.Write(blockHeader);
            zlib.Write(pixels, offset, length);
            offset += length;
        }
        uint a=1,b=0;
        foreach (byte pixel in pixels) { a=(a+pixel)%65521; b=(b+a)%65521; }
        Span<byte> checksum = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(checksum, (b << 16) | a);
        zlib.Write(checksum);

        using var png = new MemoryStream();
        png.Write([0x89,80,78,71,13,10,26,10]);
        void Chunk(ReadOnlySpan<byte> name, ReadOnlySpan<byte> bytes)
        {
            Span<byte> value = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(value,(uint)bytes.Length);
            png.Write(value); png.Write(name); png.Write(bytes);
            uint crc = uint.MaxValue;
            foreach (byte c in name) crc = Update(crc,c);
            foreach (byte c in bytes) crc = Update(crc,c);
            BinaryPrimitives.WriteUInt32BigEndian(value,~crc); png.Write(value);
        }
        byte[] header = [0,0,0,0,0,0,0,0,8,2,0,0,0];
        BinaryPrimitives.WriteUInt32BigEndian(header, width);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(4), height);
        Chunk("IHDR"u8,header);
        Chunk("IDAT"u8,zlib.ToArray()); Chunk("IEND"u8,[]);
        return png.ToArray();
    }
    private static uint Update(uint crc, byte octet)
    {
        crc ^= octet;
        for (int bit=0; bit<8; bit++) crc=(crc>>1)^((crc&1)==1 ? 0xedb88320u : 0u);
        return crc;
    }
}
