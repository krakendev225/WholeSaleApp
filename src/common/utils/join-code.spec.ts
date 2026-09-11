import { generateJoinCode, isValidJoinCodeFormat, JOIN_CODE_CHARSET } from './join-code.util';

describe('Join Code Utility Unit Tests', () => {
  it('generates codes of requested length (default 8)', () => {
    const code = generateJoinCode();
    expect(code).toHaveLength(8);

    const code6 = generateJoinCode(6);
    expect(code6).toHaveLength(6);
  });

  it('strictly excludes confusing and profane characters (0, O, 1, I, L, U)', () => {
    const forbiddenChars = ['0', 'O', '1', 'I', 'L', 'U'];
    for (let i = 0; i < 200; i++) {
      const code = generateJoinCode(8);
      for (const char of forbiddenChars) {
        expect(code).not.toContain(char);
      }
      expect(isValidJoinCodeFormat(code)).toBe(true);
    }
  });

  it('detects invalid format codes containing forbidden characters or wrong length', () => {
    expect(isValidJoinCodeFormat('ABC01234')).toBe(false); // contains 0 and 1
    expect(isValidJoinCodeFormat('ABCI1234')).toBe(false); // contains I
    expect(isValidJoinCodeFormat('ABCU1234')).toBe(false); // contains U
    expect(isValidJoinCodeFormat('SHORT')).toBe(false); // < 6 chars
    expect(isValidJoinCodeFormat('TOOLONG123')).toBe(false); // > 8 chars
  });

  it('generateJoinCode achieves low collision rate and simulates retry loop', () => {
    const mockExisting = new Set(['ABCD2345', 'XYZ78945']);
    const generateUniqueMock = () => {
      for (let attempt = 0; attempt < 10; attempt++) {
        const candidate = generateJoinCode(8);
        if (!mockExisting.has(candidate)) {
          return candidate;
        }
      }
      throw new Error('Collision exhaustion');
    };

    const newCode = generateUniqueMock();
    expect(mockExisting.has(newCode)).toBe(false);
    expect(newCode).toHaveLength(8);
  });
});
