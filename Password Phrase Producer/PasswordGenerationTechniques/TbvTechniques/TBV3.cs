using Password_Phrase_Producer.PasswordGenerationTechniques.TbvTechniques;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace PasswordPhraseProducer.PasswordGenerationTechniques.TbvTechniques
{
    internal class TBV3 : Itbv
    {
        private readonly string allCharacters = "uK9@bR]fVQ2!M4A>€c)X0a^Häe=,1§DköU#YxgÄl²3B_q&Zs$8nO*C.6d~P%tL5{hS<p7³vÜz}?EÖw(yN°r/J[Fo´i`Iü|W'j+;m-G:T";
        private TBVHelper helper = new TBVHelper();
        public static bool Cancellation { get; set; } = false;


        public string GeneratePassword(string userPassword, int code1, int code2, int code3)
        {
            if (Cancellation) return "";

            var rounds = ((long)code1 + code2 + code3) / 3 + 1;
            var tail = Math.Max(0L, ((long)code3 + code2) / 2 + userPassword.Length);
            var extra = Math.Max(0L, code1 * rounds);
            var length = userPassword.Length + Math.Max(0L, rounds) + tail + extra;
            if (length > long.MaxValue / 2 ||
                !TBVHelper.CanGenerate(2L * length, Math.Max(0L, rounds) + 2L * Math.Max(0, code3) + 3))
                return string.Empty;

            string shuffledCharacters = helper.ShuffleString(allCharacters, code1, code2, code3);
            string[] shuffledCharactersArray = helper.ConvertStringToArray(shuffledCharacters);
            string tempPassword = userPassword;
            for (int i = 1; i <= rounds; i++)
            {
                if (Cancellation) return "";

                tempPassword += shuffledCharactersArray[helper.ValidateIndex(
                    ((code1 + code3)) + ((i * code2)) + userPassword.Length,
                    shuffledCharactersArray.Length - 1)];

                tempPassword = helper.ShuffleString(tempPassword, code1, code2, code3);
            }

            for (int i = 0; i < code3; i++)
            {
                if (Cancellation) return "";

                tempPassword = helper.ShuffleString(tempPassword, code2, code1, code3);
            }

            var extended = new StringBuilder(tempPassword, (int)length);
            for (int i = (int)tail; i > 0; i--)
            {
                if (Cancellation) return "";

                extended.Append(shuffledCharactersArray[helper.ValidateIndex(
                    i + (((code1 + code3) + i) + ((code3 + code2) * i)), shuffledCharactersArray.Length - 1)]);
            }

            for (int i = 1; i <= extra; i++)
            {
                if (Cancellation) return "";

                extended.Append(shuffledCharactersArray[helper.ValidateIndex(
                    ((i + code3) + (i * code2) + (i * code1) * code1), shuffledCharactersArray.Length - 1)]);
            }

            tempPassword = extended.ToString();
            for (int i = 0; i < code3; i++)
            {
                if (Cancellation) return "";

                tempPassword = helper.ShuffleString(tempPassword, code1, code2, code3);
            }

            string reversedPassword = new string(tempPassword.Reverse().ToArray());
            reversedPassword = helper.ShuffleString(reversedPassword, code1, code3, code2);


            reversedPassword = helper.ShuffleString(reversedPassword, code1, code3, code2);
            var finalPassword = new StringBuilder(2 * tempPassword.Length);

            for (int i = 0; i < tempPassword.Length; i++)
            {
                if (Cancellation) return "";

                finalPassword.Append(tempPassword[i]);
                finalPassword.Append(reversedPassword[i]);
            }

            return finalPassword.ToString();
        }

    }
}
